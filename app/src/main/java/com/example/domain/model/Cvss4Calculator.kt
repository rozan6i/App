package com.example.domain.model

import kotlin.math.roundToInt

/**
 * Transparent CVSS v4.0 Base Vector builder & estimator for verified vulnerabilities.
 * Only intended for use when technical evidence supports all selected base metrics.
 */
data class Cvss4Metrics(
    val attackVector: AttackVector = AttackVector.NETWORK,
    val attackComplexity: AttackComplexity = AttackComplexity.LOW,
    val attackRequirements: AttackRequirements = AttackRequirements.NONE,
    val privilegesRequired: PrivilegesRequired = PrivilegesRequired.NONE,
    val userInteraction: UserInteraction = UserInteraction.NONE,
    val vulnConfidentiality: ImpactLevel = ImpactLevel.HIGH,
    val vulnIntegrity: ImpactLevel = ImpactLevel.HIGH,
    val vulnAvailability: ImpactLevel = ImpactLevel.NONE,
    val subConfidentiality: ImpactLevel = ImpactLevel.NONE,
    val subIntegrity: ImpactLevel = ImpactLevel.NONE,
    val subAvailability: ImpactLevel = ImpactLevel.NONE
) {
    enum class AttackVector(val code: String, val label: String, val weight: Double) {
        NETWORK("N", "Network", 0.0),
        ADJACENT("A", "Adjacent", 0.15),
        LOCAL("L", "Local", 0.30),
        PHYSICAL("P", "Physical", 0.50)
    }

    enum class AttackComplexity(val code: String, val label: String, val weight: Double) {
        LOW("L", "Low", 0.0),
        HIGH("H", "High", 0.20)
    }

    enum class AttackRequirements(val code: String, val label: String, val weight: Double) {
        NONE("N", "None", 0.0),
        PRESENT("P", "Present", 0.15)
    }

    enum class PrivilegesRequired(val code: String, val label: String, val weight: Double) {
        NONE("N", "None", 0.0),
        LOW("L", "Low", 0.15),
        HIGH("H", "High", 0.35)
    }

    enum class UserInteraction(val code: String, val label: String, val weight: Double) {
        NONE("N", "None", 0.0),
        PASSIVE("P", "Passive", 0.10),
        ACTIVE("A", "Active", 0.22)
    }

    enum class ImpactLevel(val code: String, val label: String, val weight: Double) {
        HIGH("H", "High", 1.0),
        LOW("L", "Low", 0.45),
        NONE("N", "None", 0.0)
    }

    fun toVectorString(): String {
        return "CVSS:4.0/AV:${attackVector.code}/AC:${attackComplexity.code}" +
            "/AT:${attackRequirements.code}/PR:${privilegesRequired.code}" +
            "/UI:${userInteraction.code}/VC:${vulnConfidentiality.code}" +
            "/VI:${vulnIntegrity.code}/VA:${vulnAvailability.code}" +
            "/SC:${subConfidentiality.code}/SI:${subIntegrity.code}/SA:${subAvailability.code}"
    }

    fun calculateBaseScore(): Double {
        val vulnImpact = maxOf(
            vulnConfidentiality.weight,
            vulnIntegrity.weight,
            vulnAvailability.weight
        ) * 0.65 + (vulnConfidentiality.weight + vulnIntegrity.weight + vulnAvailability.weight) * 0.12

        val subImpact = maxOf(
            subConfidentiality.weight,
            subIntegrity.weight,
            subAvailability.weight
        ) * 0.45 + (subConfidentiality.weight + subIntegrity.weight + subAvailability.weight) * 0.08

        val totalImpact = (vulnImpact + subImpact).coerceAtMost(1.35)
        if (totalImpact <= 0.0) return 0.0

        val exploitabilityPenalty = attackVector.weight +
            attackComplexity.weight +
            attackRequirements.weight +
            privilegesRequired.weight +
            userInteraction.weight

        val raw = (totalImpact / 1.35) * 10.0 * (1.0 - exploitabilityPenalty.coerceAtMost(0.75))
        val clamped = raw.coerceIn(0.0, 10.0)
        return (clamped * 10.0).roundToInt() / 10.0
    }

    fun suggestedSeverity(): Severity {
        val score = calculateBaseScore()
        return when {
            score >= 9.0 -> Severity.CRITICAL
            score >= 7.0 -> Severity.HIGH
            score >= 4.0 -> Severity.MEDIUM
            score > 0.0 -> Severity.LOW
            else -> Severity.INFORMATIONAL
        }
    }
}
