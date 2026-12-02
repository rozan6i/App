package com.example.domain.model

import kotlin.math.roundToInt

data class SecurityScoreBreakdown(
    val score: Int?, // null if zero checks and zero findings exist yet
    val riskLevel: RiskLevel,
    val verifiedCritical: Int,
    val verifiedHigh: Int,
    val verifiedMedium: Int,
    val verifiedLow: Int,
    val verifiedInfo: Int,
    val unverifiedObservations: Int,
    val fixedOrAcceptedCount: Int,
    val passedChecks: Int,
    val failedChecks: Int,
    val warningChecks: Int,
    val manualChecks: Int,
    val untestedOrErrorChecks: Int,
    val coveragePercent: Int,
    val assetImportanceLabel: String,
    val assetWeight: Double,
    val penaltyApplied: Double,
    val explanation: String
)

object SecurityScoreCalculator {
    /**
     * Transparent posture calculation:
     * - Starts from 100 baseline when at least one check or finding exists.
     * - Deducts weighted penalties ONLY for active verified findings (not Fixed/False Positive).
     * - Unverified observations apply a small review-pending modifier (clearly separated).
     * - Never claims breach probability or security certification.
     */
    fun calculate(
        findings: List<FindingSummaryInput>,
        checks: List<CheckClassification>,
        assetCriticality: AssetCriticality
    ): SecurityScoreBreakdown {
        val activeFindings = findings.filter {
            it.status != WorkflowStatus.FALSE_POSITIVE && it.status != WorkflowStatus.FIXED
        }
        val fixedOrAccepted = findings.count {
            it.status == WorkflowStatus.FIXED || it.status == WorkflowStatus.ACCEPTED_RISK
        }

        val verified = activeFindings.filter { it.isVerified || it.status == WorkflowStatus.VERIFIED }
        val unverified = activeFindings.filter { !(it.isVerified || it.status == WorkflowStatus.VERIFIED) }

        val vCrit = verified.count { it.severity == Severity.CRITICAL }
        val vHigh = verified.count { it.severity == Severity.HIGH }
        val vMed = verified.count { it.severity == Severity.MEDIUM }
        val vLow = verified.count { it.severity == Severity.LOW }
        val vInfo = verified.count { it.severity == Severity.INFORMATIONAL }

        val passed = checks.count { it == CheckClassification.PASS }
        val failed = checks.count { it == CheckClassification.FAIL }
        val warning = checks.count { it == CheckClassification.WARNING }
        val manual = checks.count { it == CheckClassification.MANUAL }
        val untested = checks.count {
            it == CheckClassification.NOT_TESTED || it == CheckClassification.ERROR
        }

        val totalChecks = checks.size
        val evaluatedChecks = passed + failed + warning
        val coveragePercent = if (totalChecks == 0) 0 else ((evaluatedChecks * 100.0) / totalChecks).roundToInt()

        val hasAnyData = totalChecks > 0 || findings.isNotEmpty()
        if (!hasAnyData) {
            return SecurityScoreBreakdown(
                score = null,
                riskLevel = RiskLevel.INFORMATIONAL,
                verifiedCritical = 0,
                verifiedHigh = 0,
                verifiedMedium = 0,
                verifiedLow = 0,
                verifiedInfo = 0,
                unverifiedObservations = 0,
                fixedOrAcceptedCount = 0,
                passedChecks = 0,
                failedChecks = 0,
                warningChecks = 0,
                manualChecks = 0,
                untestedOrErrorChecks = 0,
                coveragePercent = 0,
                assetImportanceLabel = assetCriticality.label,
                assetWeight = assetCriticality.weight,
                penaltyApplied = 0.0,
                explanation = "No automated scans or findings recorded yet. Run a passive scan or log manual verification results to compute an assessment posture score."
            )
        }

        val verifiedPenalty = (vCrit * 25.0 + vHigh * 14.0 + vMed * 7.0 + vLow * 2.5 + vInfo * 0.5) * assetCriticality.weight
        val unverifiedModifier = (unverified.size * 1.5).coerceAtMost(10.0)
        val totalPenalty = ((verifiedPenalty + unverifiedModifier) * 10.0).roundToInt() / 10.0
        val computedScore = (100.0 - totalPenalty).coerceIn(0.0, 100.0).roundToInt()

        val riskLevel = when {
            vCrit > 0 || computedScore < 40 -> RiskLevel.CRITICAL
            vHigh > 0 || computedScore < 65 -> RiskLevel.HIGH
            vMed > 0 || computedScore < 85 -> RiskLevel.MEDIUM
            vLow > 0 || unverified.isNotEmpty() -> RiskLevel.LOW
            else -> RiskLevel.INFORMATIONAL
        }

        val explanation = buildString {
            append("Baseline 100 minus ${totalPenalty} pts ")
            append("(Verified: ${vCrit}C/${vHigh}H/${vMed}M/${vLow}L x ${assetCriticality.weight} asset weight; ")
            append("Unverified observations modifier: -${unverifiedModifier} pts). ")
            append("Assessment coverage: $coveragePercent% ($evaluatedChecks/$totalChecks checks). ")
            append("Note: This score reflects observed technical posture within defined scope only—not breach probability or security certification.")
        }

        return SecurityScoreBreakdown(
            score = computedScore,
            riskLevel = riskLevel,
            verifiedCritical = vCrit,
            verifiedHigh = vHigh,
            verifiedMedium = vMed,
            verifiedLow = vLow,
            verifiedInfo = vInfo,
            unverifiedObservations = unverified.size,
            fixedOrAcceptedCount = fixedOrAccepted,
            passedChecks = passed,
            failedChecks = failed,
            warningChecks = warning,
            manualChecks = manual,
            untestedOrErrorChecks = untested,
            coveragePercent = coveragePercent,
            assetImportanceLabel = assetCriticality.label,
            assetWeight = assetCriticality.weight,
            penaltyApplied = totalPenalty,
            explanation = explanation
        )
    }

    data class FindingSummaryInput(
        val severity: Severity,
        val status: WorkflowStatus,
        val isVerified: Boolean
    )
}
