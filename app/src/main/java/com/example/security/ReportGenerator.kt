package com.example.security

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import com.example.domain.model.CheckClassification
import com.example.domain.model.SecurityScoreBreakdown
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class ReportProjectInput(
    val projectName: String,
    val clientOrg: String,
    val assessmentType: String,
    val targetDomain: String,
    val targetAppName: String,
    val apiBaseUrl: String,
    val apkFileName: String,
    val description: String,
    val authorizedBy: String,
    val testingScope: String,
    val excludedTargets: String,
    val startDate: String,
    val deadline: String
)

data class ReportCheckInput(
    val module: String,
    val checkCode: String,
    val title: String,
    val classification: CheckClassification,
    val detail: String,
    val limitationNote: String
)

data class ReportFindingInput(
    val id: String,
    val title: String,
    val affectedAsset: String,
    val affectedComponent: String,
    val category: String,
    val severity: Severity,
    val cvss4Score: Double?,
    val cvss4Vector: String,
    val cweId: String,
    val owaspRef: String,
    val description: String,
    val technicalEvidence: String,
    val reproductionSteps: String,
    val impact: String,
    val likelihood: String,
    val businessRisk: String,
    val remediation: String,
    val status: WorkflowStatus,
    val isVerified: Boolean,
    val discoveredAt: Long,
    val retestResult: String
)

data class ReportEvidenceInput(
    val id: String,
    val findingId: String?,
    val type: String,
    val title: String,
    val content: String,
    val createdAt: Long
)

data class GeneratedReportFile(
    val file: File,
    val fileName: String
)

/**
 * Generates professional multi-page PDF reports (all 13 required sections + severity chart)
 * and RFC-4180 CSV exports without external PDF bloat.
 */
object ReportGenerator {

    private val dateFmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)

    fun generateCsvReport(
        context: Context,
        project: ReportProjectInput,
        findings: List<ReportFindingInput>,
        checks: List<ReportCheckInput>,
        score: SecurityScoreBreakdown
    ): GeneratedReportFile {
        val reportsDir = File(context.filesDir, "reports").apply { mkdirs() }
        val safeName = project.projectName.replace(Regex("[^A-Za-z0-9_-]"), "_").take(32).ifBlank { "Assessment" }
        val fileName = "${safeName}_Report_${System.currentTimeMillis()}.csv"
        val outFile = File(reportsDir, fileName)

        val sb = StringBuilder()
        sb.appendLine("# SecAuditor Security Assessment CSV Export")
        sb.appendLine("# Project,${csv(project.projectName)},Client,${csv(project.clientOrg)},Score,${score.score?.toString() ?: "N/A"},Risk,${csv(score.riskLevel.label)},Coverage,${score.coveragePercent}%")
        sb.appendLine("# Disclaimer: This report reflects observed findings within authorized scope and does NOT constitute security certification or guarantee.")
        sb.appendLine()
        sb.appendLine("RecordType,ID,Title,Severity,Verified,Status,CVSS4_Score,CVSS4_Vector,CWE,OWASP_Ref,AffectedAsset,Component,Category,Description,TechnicalEvidence_Redacted,Remediation,RetestResult")

        findings.forEach { f ->
            val redactedEv = SensitiveDataRedactor.redact(f.technicalEvidence).sanitizedText
            sb.appendLine(
                listOf(
                    "FINDING",
                    f.id,
                    f.title,
                    f.severity.label,
                    if (f.isVerified) "VERIFIED" else "UNVERIFIED_OBSERVATION",
                    f.status.label,
                    f.cvss4Score?.toString() ?: "N/A",
                    f.cvss4Vector.ifBlank { "N/A" },
                    f.cweId,
                    f.owaspRef,
                    f.affectedAsset,
                    f.affectedComponent,
                    f.category,
                    f.description,
                    redactedEv,
                    f.remediation,
                    f.retestResult
                ).joinToString(",") { csv(it) }
            )
        }

        sb.appendLine()
        sb.appendLine("RecordType,Module,CheckCode,Title,Classification,Detail,LimitationNote")
        checks.forEach { c ->
            sb.appendLine(
                listOf(
                    "CHECK",
                    c.module,
                    c.checkCode,
                    c.title,
                    c.classification.label,
                    SensitiveDataRedactor.redact(c.detail).sanitizedText,
                    c.limitationNote
                ).joinToString(",") { csv(it) }
            )
        }

        outFile.writeText(sb.toString(), Charsets.UTF_8)
        return GeneratedReportFile(outFile, fileName)
    }

    fun generatePdfReport(
        context: Context,
        project: ReportProjectInput,
        findings: List<ReportFindingInput>,
        checks: List<ReportCheckInput>,
        evidenceList: List<ReportEvidenceInput>,
        score: SecurityScoreBreakdown
    ): GeneratedReportFile {
        val reportsDir = File(context.filesDir, "reports").apply { mkdirs() }
        val safeName = project.projectName.replace(Regex("[^A-Za-z0-9_-]"), "_").take(32).ifBlank { "Assessment" }
        val fileName = "${safeName}_Security_Report_${System.currentTimeMillis()}.pdf"
        val outFile = File(reportsDir, fileName)

        val pdf = PdfDocument()
        val pageWidth = 595 // A4 points
        val pageHeight = 842
        val margin = 42f
        val contentWidth = pageWidth - margin * 2

        val titlePaint = Paint().apply {
            color = Color.parseColor("#0B1320")
            textSize = 22f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val h1Paint = Paint().apply {
            color = Color.parseColor("#0E7490")
            textSize = 14f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val h2Paint = Paint().apply {
            color = Color.parseColor("#1E293B")
            textSize = 11.5f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val bodyPaint = Paint().apply {
            color = Color.parseColor("#1E293B")
            textSize = 9.5f
            typeface = Typeface.DEFAULT
            isAntiAlias = true
        }
        val monoPaint = Paint().apply {
            color = Color.parseColor("#334155")
            textSize = 8.5f
            typeface = Typeface.MONOSPACE
            isAntiAlias = true
        }
        val mutedPaint = Paint().apply {
            color = Color.parseColor("#64748B")
            textSize = 8.5f
            isAntiAlias = true
        }

        var pageNum = 1
        var currentPage = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
        var canvas = currentPage.canvas
        var y = margin + 10f

        fun newPage() {
            // Footer
            canvas.drawText(
                "Confidential — Authorized Security Assessment | Page $pageNum | Does NOT constitute certification",
                margin,
                pageHeight - 22f,
                mutedPaint
            )
            pdf.finishPage(currentPage)
            pageNum++
            currentPage = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNum).create())
            canvas = currentPage.canvas
            y = margin + 10f
        }

        fun ensureSpace(needed: Float) {
            if (y + needed > pageHeight - 44f) {
                newPage()
            }
        }

        fun drawWrapped(text: String, paint: Paint, indent: Float = 0f, lineHeight: Float = 13f) {
            val maxW = contentWidth - indent
            for (paragraph in text.lines()) {
                if (paragraph.isBlank()) {
                    y += lineHeight * 0.6f
                    continue
                }
                var remaining = paragraph
                while (remaining.isNotEmpty()) {
                    val count = paint.breakText(remaining, true, maxW, null).coerceAtLeast(1)
                    ensureSpace(lineHeight)
                    canvas.drawText(remaining.substring(0, count), margin + indent, y, paint)
                    y += lineHeight
                    remaining = remaining.substring(count).trimStart()
                }
            }
        }

        fun drawSectionHeader(num: String, title: String) {
            ensureSpace(32f)
            y += 8f
            canvas.drawText("$num. $title", margin, y, h1Paint)
            y += 5f
            val linePaint = Paint().apply {
                color = Color.parseColor("#CBD5E1")
                strokeWidth = 1f
            }
            canvas.drawLine(margin, y, pageWidth - margin, y, linePaint)
            y += 14f
        }

        // 1. COVER PAGE
        val coverBanner = Paint().apply { color = Color.parseColor("#0A1018") }
        canvas.drawRect(0f, 0f, pageWidth.toFloat(), 210f, coverBanner)
        val bannerTitle = Paint(titlePaint).apply { color = Color.WHITE; textSize = 24f }
        val bannerSub = Paint(bodyPaint).apply { color = Color.parseColor("#22D3EE"); textSize = 12f }
        val bannerMeta = Paint(bodyPaint).apply { color = Color.parseColor("#CBD5E1"); textSize = 10f }

        canvas.drawText("SECURITY ASSESSMENT REPORT", margin, 74f, bannerTitle)
        canvas.drawText(project.projectName.ifBlank { "Security Assessment" }, margin, 102f, bannerSub)
        canvas.drawText("Client / Organization: ${project.clientOrg.ifBlank { "N/A" }}", margin, 134f, bannerMeta)
        canvas.drawText("Assessment Type: ${project.assessmentType}", margin, 152f, bannerMeta)
        canvas.drawText("Generated: ${dateFmt.format(Date())}", margin, 170f, bannerMeta)
        canvas.drawText("Authorized By: ${project.authorizedBy.ifBlank { "Explicit Tester Confirmation" }}", margin, 188f, bannerMeta)

        y = 245f
        drawSectionHeader("2", "Client & Target Information")
        drawWrapped(
            """
            Project: ${project.projectName}
            Client / Organization: ${project.clientOrg.ifBlank { "Unspecified" }}
            Target Domain: ${project.targetDomain.ifBlank { "N/A" }}
            Target Application: ${project.targetAppName.ifBlank { "N/A" }}
            API Base URL: ${project.apiBaseUrl.ifBlank { "N/A" }}
            APK Artifact: ${project.apkFileName.ifBlank { "N/A" }}
            Assessment Window: ${project.startDate.ifBlank { "Unspecified" }} to ${project.deadline.ifBlank { "Unspecified" }}
            """.trimIndent(),
            bodyPaint
        )

        drawSectionHeader("3", "Executive Summary")
        val verifiedFindings = findings.filter { it.isVerified || it.status == WorkflowStatus.VERIFIED }
        val unverifiedFindings = findings.filter { !(it.isVerified || it.status == WorkflowStatus.VERIFIED) }
        drawWrapped(
            "This authorized security assessment evaluated ${project.projectName} (${project.assessmentType}). " +
                "A total of ${verifiedFindings.size} verified vulnerability finding(s) and ${unverifiedFindings.size} unverified observation(s) were recorded across ${checks.size} executed or reviewed technical checks " +
                "(Coverage: ${score.coveragePercent}%). Assessment posture score: ${score.score?.let { "$it / 100 (${score.riskLevel.label})" } ?: "Not Yet Scored"}.",
            bodyPaint
        )

        drawSectionHeader("4", "Assessment Scope & Exclusions")
        drawWrapped(
            "Authorized Testing Scope:\n${project.testingScope.ifBlank { "Restricted strictly to project target domain/API/APK." }}\n\n" +
                "Excluded Targets:\n${project.excludedTargets.ifBlank { "All third-party infrastructure and non-authorized domains." }}",
            bodyPaint
        )

        drawSectionHeader("5", "Methodology")
        drawWrapped(
            "Testing followed recognized industry standards: OWASP Web Security Testing Guide (WSTG), OWASP ASVS, OWASP Top 10, OWASP API Security Top 10, OWASP MASVS/MASTG, CWE, CVSS 4.0 (applied strictly to verified findings with supporting evidence), and NIST assessment principles across an 11-stage lifecycle.",
            bodyPaint
        )

        drawSectionHeader("6", "Testing Limitations & Environment Constraints")
        val limitedChecks = checks.filter { it.limitationNote.isNotBlank() || it.classification == CheckClassification.NOT_TESTED || it.classification == CheckClassification.MANUAL }
        drawWrapped(
            "On-device mobile testing operates strictly within Android OS sandbox and authorization boundaries. Automated checks do not perform destructive exploitation, DoS, credential brute-force, arbitrary port scanning, or dynamic runtime instrumentation of third-party APKs without an authorized lab device/emulator. " +
                "Items requiring manual or lab-device verification (${limitedChecks.size} checks) are explicitly marked MANUAL or NOT TESTED and are never converted to PASS.",
            bodyPaint
        )

        // Page 2+: Score & Charts
        newPage()
        drawSectionHeader("7", "Security Score & Transparent Methodology")
        drawWrapped(
            "Posture Score: ${score.score?.let { "$it / 100" } ?: "N/A"} | Overall Risk Level: ${score.riskLevel.label}\n" +
                "Asset Importance Weight: ${score.assetImportanceLabel} (x${score.assetWeight})\n" +
                "Calculation Breakdown: ${score.explanation}\n" +
                "Checks Summary: ${score.passedChecks} PASS | ${score.failedChecks} FAIL | ${score.warningChecks} WARNING | ${score.manualChecks} MANUAL | ${score.untestedOrErrorChecks} NOT TESTED/ERROR",
            bodyPaint
        )

        drawSectionHeader("8", "Vulnerability Summary & Severity Distribution")
        drawSeverityBarChart(canvas, margin, y, contentWidth, verifiedFindings, unverifiedFindings)
        y += 128f

        drawSectionHeader("9", "Detailed Findings (Verified vs. Unverified Observations)")
        if (findings.isEmpty()) {
            drawWrapped("No findings have been logged in this assessment.", bodyPaint)
        } else {
            drawWrapped("9A. VERIFIED VULNERABILITIES (${verifiedFindings.size})", h2Paint)
            if (verifiedFindings.isEmpty()) drawWrapped("None recorded.", mutedPaint, 8f)
            verifiedFindings.forEach { f ->
                ensureSpace(90f)
                drawWrapped("${f.id}: ${f.title} [${f.severity.label}] — Status: ${f.status.label}", h2Paint, 4f)
                drawWrapped(
                    "Asset: ${f.affectedAsset} (${f.affectedComponent}) | Category: ${f.category}\n" +
                        "CWE: ${f.cweId.ifBlank { "N/A" }} | OWASP: ${f.owaspRef.ifBlank { "N/A" }} | CVSS 4.0: ${f.cvss4Score?.let { "$it (${f.cvss4Vector})" } ?: "Unassigned"}\n" +
                        "Description: ${f.description}\nImpact: ${f.impact} | Likelihood: ${f.likelihood} | Business Risk: ${f.businessRisk}",
                    bodyPaint,
                    8f
                )
                y += 6f
            }

            y += 6f
            drawWrapped("9B. UNVERIFIED OBSERVATIONS (${unverifiedFindings.size})", h2Paint)
            if (unverifiedFindings.isEmpty()) drawWrapped("None recorded.", mutedPaint, 8f)
            unverifiedFindings.forEach { f ->
                ensureSpace(65f)
                drawWrapped("${f.id}: ${f.title} [${f.severity.label} — UNVERIFIED] — Status: ${f.status.label}", h2Paint, 4f)
                drawWrapped(
                    "Asset: ${f.affectedAsset} (${f.affectedComponent})\nDescription: ${f.description}",
                    bodyPaint,
                    8f
                )
                y += 4f
            }
        }

        drawSectionHeader("10", "Technical Evidence (Redacted)")
        if (evidenceList.isEmpty() && findings.none { it.technicalEvidence.isNotBlank() }) {
            drawWrapped("No technical evidence excerpts attached.", mutedPaint)
        } else {
            findings.filter { it.technicalEvidence.isNotBlank() }.forEach { f ->
                ensureSpace(40f)
                drawWrapped("${f.id} Evidence:", h2Paint, 4f)
                drawWrapped(SensitiveDataRedactor.redact(f.technicalEvidence).sanitizedText.take(600), monoPaint, 8f, 11f)
            }
            evidenceList.forEach { ev ->
                ensureSpace(40f)
                drawWrapped("[${ev.type}] ${ev.title} (Ref: ${ev.findingId ?: "General"}) — ${dateFmt.format(Date(ev.createdAt))}", h2Paint, 4f)
                if (ev.content.isNotBlank()) {
                    drawWrapped(SensitiveDataRedactor.redact(ev.content).sanitizedText.take(600), monoPaint, 8f, 11f)
                }
            }
        }

        drawSectionHeader("11", "Remediation Recommendations")
        if (findings.isEmpty()) {
            drawWrapped("Maintain secure baseline configurations and complete any pending Manual Verification procedures.", bodyPaint)
        } else {
            findings.sortedByDescending { it.severity.rank }.forEach { f ->
                ensureSpace(36f)
                drawWrapped("${f.id} [${f.severity.label}] — ${f.title}:", h2Paint, 4f)
                drawWrapped(f.remediation.ifBlank { "Apply least-privilege and defense-in-depth hardening." }, bodyPaint, 8f)
            }
        }

        drawSectionHeader("12", "Retesting Results")
        val retested = findings.filter { it.retestResult.isNotBlank() || it.status == WorkflowStatus.FIXED }
        if (retested.isEmpty()) {
            drawWrapped("No formal retest outcomes recorded yet.", bodyPaint)
        } else {
            retested.forEach { f ->
                ensureSpace(30f)
                drawWrapped("${f.id} (${f.status.label}): ${f.retestResult.ifBlank { "Marked Fixed" }}", bodyPaint, 4f)
            }
        }

        drawSectionHeader("13", "Final Assessment Conclusion & Disclaimer")
        drawWrapped(
            "This report documents technical security observations gathered strictly within the authorized scope and timeframe of the engagement. " +
                "It does NOT constitute a security certification, compliance attestation, or guarantee that the target system is free from vulnerabilities.",
            bodyPaint
        )

        canvas.drawText(
            "Confidential — Authorized Security Assessment | Page $pageNum | Does NOT constitute certification",
            margin,
            pageHeight - 22f,
            mutedPaint
        )
        pdf.finishPage(currentPage)

        FileOutputStream(outFile).use { fos ->
            pdf.writeTo(fos)
        }
        pdf.close()

        return GeneratedReportFile(outFile, fileName)
    }

    private fun drawSeverityBarChart(
        canvas: Canvas,
        x: Float,
        y: Float,
        width: Float,
        verified: List<ReportFindingInput>,
        unverified: List<ReportFindingInput>
    ) {
        val all = verified + unverified
        val counts = listOf(
            Triple("Critical", all.count { it.severity == Severity.CRITICAL }, Color.parseColor("#EF4444")),
            Triple("High", all.count { it.severity == Severity.HIGH }, Color.parseColor("#F97316")),
            Triple("Medium", all.count { it.severity == Severity.MEDIUM }, Color.parseColor("#F59E0B")),
            Triple("Low", all.count { it.severity == Severity.LOW }, Color.parseColor("#0EA5E9")),
            Triple("Info", all.count { it.severity == Severity.INFORMATIONAL }, Color.parseColor("#64748B"))
        )
        val maxVal = (counts.maxOfOrNull { it.second } ?: 1).coerceAtLeast(1)
        val labelPaint = Paint().apply {
            color = Color.parseColor("#1E293B")
            textSize = 9.5f
            isAntiAlias = true
        }
        val bgPaint = Paint().apply { color = Color.parseColor("#E2E8F0") }

        var rowY = y + 6f
        val barStartX = x + 68f
        val maxBarW = width - 110f
        counts.forEach { (label, count, colorHex) ->
            canvas.drawText(label, x, rowY + 11f, labelPaint)
            canvas.drawRect(barStartX, rowY, barStartX + maxBarW, rowY + 13f, bgPaint)
            if (count > 0) {
                val barW = (count.toFloat() / maxVal.toFloat()) * maxBarW
                val barPaint = Paint().apply { color = colorHex }
                canvas.drawRect(barStartX, rowY, barStartX + barW.coerceAtLeast(6f), rowY + 13f, barPaint)
            }
            canvas.drawText(count.toString(), barStartX + maxBarW + 10f, rowY + 11f, labelPaint)
            rowY += 22f
        }
    }

    fun generateHtmlReport(
        context: Context,
        project: ReportProjectInput,
        findings: List<ReportFindingInput>,
        checks: List<ReportCheckInput>,
        evidenceList: List<ReportEvidenceInput>,
        score: SecurityScoreBreakdown
    ): GeneratedReportFile {
        val reportsDir = File(context.filesDir, "reports").apply { mkdirs() }
        val safeName = project.projectName.replace(Regex("[^A-Za-z0-9_-]"), "_").take(32).ifBlank { "Assessment" }
        val fileName = "${safeName}_Report_${System.currentTimeMillis()}.html"
        val outFile = File(reportsDir, fileName)

        val verified = findings.filter { it.isVerified || it.status == WorkflowStatus.VERIFIED }
        val unverified = findings.filter { !(it.isVerified || it.status == WorkflowStatus.VERIFIED) }
        val maxSev = listOf(
            Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL
        ).maxOf { sev -> findings.count { it.severity == sev } }.coerceAtLeast(1)

        fun sevBar(label: String, sev: Severity, color: String): String {
            val count = findings.count { it.severity == sev }
            val pct = ((count.toDouble() / maxSev.toDouble()) * 100).toInt()
            return """
                <div class="bar-row">
                  <span class="bar-label">$label</span>
                  <div class="bar-track"><div class="bar-fill" style="width:${if (count > 0) pct.coerceAtLeast(6) else 0}%;background:$color;"></div></div>
                  <span class="bar-val">$count</span>
                </div>
            """.trimIndent()
        }

        val findingsHtml = if (findings.isEmpty()) {
            "<p class=\"muted\">No findings have been logged in this assessment.</p>"
        } else {
            buildString {
                append("<h3>9A. Verified Vulnerabilities (${verified.size})</h3>")
                if (verified.isEmpty()) append("<p class=\"muted\">None recorded.</p>")
                verified.forEach { f ->
                    append(renderFindingHtml(f))
                }
                append("<h3>9B. Unverified Observations (${unverified.size})</h3>")
                if (unverified.isEmpty()) append("<p class=\"muted\">None recorded.</p>")
                unverified.forEach { f ->
                    append(renderFindingHtml(f))
                }
            }
        }

        val checksHtml = if (checks.isEmpty()) {
            "<p class=\"muted\">No automated or manual checks executed yet.</p>"
        } else {
            buildString {
                append("<table><thead><tr><th>Module</th><th>Code</th><th>Check</th><th>Classification</th><th>Detail</th></tr></thead><tbody>")
                checks.forEach { c ->
                    append(
                        "<tr><td>${esc(c.module)}</td><td><code>${esc(c.checkCode)}</code></td>" +
                            "<td>${esc(c.title)}</td><td><strong>${esc(c.classification.label)}</strong></td>" +
                            "<td>${esc(SensitiveDataRedactor.redact(c.detail).sanitizedText)}" +
                            (if (c.limitationNote.isNotBlank()) "<br><span class=\"muted\">Limitation: ${esc(c.limitationNote)}</span>" else "") +
                            "</td></tr>"
                    )
                }
                append("</tbody></table>")
            }
        }

        val evidenceHtml = if (evidenceList.isEmpty() && findings.none { it.technicalEvidence.isNotBlank() }) {
            "<p class=\"muted\">No technical evidence excerpts attached.</p>"
        } else {
            buildString {
                findings.filter { it.technicalEvidence.isNotBlank() }.forEach { f ->
                    append("<div class=\"card\"><strong>${esc(f.id)} Technical Evidence (Redacted)</strong><pre>${esc(SensitiveDataRedactor.redact(f.technicalEvidence).sanitizedText)}</pre></div>")
                }
                evidenceList.forEach { ev ->
                    append("<div class=\"card\"><strong>[${esc(ev.type)}] ${esc(ev.title)}</strong> <span class=\"muted\">(${dateFmt.format(Date(ev.createdAt))})</span><pre>${esc(SensitiveDataRedactor.redact(ev.content).sanitizedText)}</pre></div>")
                }
            }
        }

        val html = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1" />
              <title>${esc(project.projectName)} - Security Assessment Report</title>
              <style>
                body{font-family:system-ui,-apple-system,sans-serif;background:#05070a;color:#f1f5f9;margin:0;padding:16px;line-height:1.5}
                .wrap{max-width:860px;margin:0 auto}
                .cover{background:#0d1219;border:1px solid #253142;border-radius:12px;padding:24px;margin-bottom:20px}
                h1{margin:0 0 6px;color:#00e5ff;font-size:24px}
                h2{color:#22d3ee;border-bottom:1px solid #253142;padding-bottom:6px;margin-top:26px;font-size:18px}
                h3{color:#e2e8f0;font-size:15px;margin-top:16px}
                .card{background:#111720;border:1px solid #253142;border-radius:10px;padding:14px;margin:10px 0}
                .muted{color:#94a3b8;font-size:13px}
                .badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:700;background:#18202c;border:1px solid #334155}
                pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b0f15;padding:2px 5px;border-radius:4px;font-size:12px;white-space:pre-wrap;word-break:break-word}
                pre{padding:10px;border:1px solid #1e293b;overflow-x:auto}
                table{width:100%;border-collapse:collapse;margin:10px 0;font-size:13px}
                th,td{border:1px solid #253142;padding:8px;text-align:left;vertical-align:top}
                th{background:#141b25;color:#22d3ee}
                .bar-row{display:flex;align-items:center;gap:10px;margin:6px 0}
                .bar-label{width:70px;font-size:13px}
                .bar-track{flex:1;height:12px;background:#1e293b;border-radius:6px;overflow:hidden}
                .bar-fill{height:100%;border-radius:6px}
                .bar-val{width:28px;text-align:right;font-weight:700;font-size:13px}
                @media print{body{background:#fff;color:#0f172a}.cover,.card,th{background:#f8fafc;color:#0f172a;border-color:#cbd5e1}pre,code{background:#f1f5f9}}
              </style>
            </head>
            <body>
              <div class="wrap">
                <div class="cover">
                  <div class="muted">AUTHORIZED SECURITY ASSESSMENT REPORT</div>
                  <h1>${esc(project.projectName.ifBlank { "Security Assessment" })}</h1>
                  <p>Client: <strong>${esc(project.clientOrg.ifBlank { "Internal" })}</strong> | Type: <strong>${esc(project.assessmentType)}</strong></p>
                  <p class="muted">Generated: ${dateFmt.format(Date())} | Authorized By: ${esc(project.authorizedBy.ifBlank { "Explicit Tester Confirmation" })}</p>
                </div>

                <h2>1-2. Client & Target Information</h2>
                <div class="card">
                  Domain: <code>${esc(project.targetDomain.ifBlank { "N/A" })}</code><br/>
                  App: <code>${esc(project.targetAppName.ifBlank { "N/A" })}</code><br/>
                  API Base URL: <code>${esc(project.apiBaseUrl.ifBlank { "N/A" })}</code><br/>
                  APK Artifact: <code>${esc(project.apkFileName.ifBlank { "N/A" })}</code><br/>
                  Window: ${esc(project.startDate.ifBlank { "Unspecified" })} to ${esc(project.deadline.ifBlank { "Unspecified" })}
                </div>

                <h2>3. Executive Summary</h2>
                <p>Verified findings: <strong>${verified.size}</strong> | Unverified observations: <strong>${unverified.size}</strong> | Checks evaluated: <strong>${checks.size}</strong> (Coverage: <strong>${score.coveragePercent}%</strong>).</p>

                <h2>4. Assessment Scope & Exclusions</h2>
                <div class="card">
                  <strong>Authorized Scope:</strong><br/>${esc(project.testingScope.ifBlank { "Strictly bounded to declared project target." })}<br/><br/>
                  <strong>Excluded Targets:</strong><br/>${esc(project.excludedTargets.ifBlank { "All out-of-scope domains and third-party infrastructure." })}
                </div>

                <h2>5-6. Methodology & Technical Limitations</h2>
                <p>Aligned with OWASP WSTG, ASVS, Top 10, API Security Top 10, MASVS/MASTG, CWE, and CVSS 4.0. Automated mobile checks are strictly passive or rate-limited non-destructive checks; checks requiring dynamic device instrumentation or source AST decompilation are marked <code>MANUAL</code> or <code>NOT TESTED</code>.</p>

                <h2>7. Transparent Security Score</h2>
                <div class="card">
                  <strong>Posture Score:</strong> ${score.score?.let { "$it / 100" } ?: "Not Yet Scored"} (${esc(score.riskLevel.label)})<br/>
                  <span class="muted">${esc(score.explanation)}</span>
                </div>

                <h2>8. Vulnerability Summary & Severity Chart</h2>
                <div class="card">
                  ${sevBar("Critical", Severity.CRITICAL, "#ff3b5c")}
                  ${sevBar("High", Severity.HIGH, "#ff7a2f")}
                  ${sevBar("Medium", Severity.MEDIUM, "#f5b82e")}
                  ${sevBar("Low", Severity.LOW, "#38bdf8")}
                  ${sevBar("Info", Severity.INFORMATIONAL, "#94a3b8")}
                </div>

                <h2>9. Detailed Findings</h2>
                $findingsHtml

                <h2>10. Technical Checks & Redacted Evidence</h2>
                $checksHtml
                $evidenceHtml

                <h2>11-12. Remediation & Retesting</h2>
                ${if (findings.isEmpty()) "<p class=\"muted\">No remediation items logged.</p>" else findings.joinToString("") { f ->
                    "<div class=\"card\"><strong>${esc(f.id)} [${esc(f.severity.label)}] ${esc(f.title)}</strong><br/>Remediation: ${esc(f.remediation)}<br/><span class=\"muted\">Retest (${esc(f.status.label)}): ${esc(f.retestResult.ifBlank { "Pending" })}</span></div>"
                }}

                <h2>13. Final Assessment Conclusion & Disclaimer</h2>
                <div class="card muted">
                  This report documents technical observations gathered strictly within authorized scope. It does NOT constitute security certification, compliance attestation, or a guarantee against future compromise.
                </div>
              </div>
            </body>
            </html>
        """.trimIndent()

        outFile.writeText(html, Charsets.UTF_8)
        return GeneratedReportFile(outFile, fileName)
    }

    private fun renderFindingHtml(f: ReportFindingInput): String {
        return """
            <div class="card">
              <span class="badge">${esc(f.id)}</span>
              <span class="badge">${esc(f.severity.label)}</span>
              <span class="badge">${esc(f.status.label)}</span>
              <h3>${esc(f.title)}</h3>
              <p class="muted">Asset: ${esc(f.affectedAsset)} (${esc(f.affectedComponent)}) | CWE: ${esc(f.cweId.ifBlank { "N/A" })} | OWASP: ${esc(f.owaspRef.ifBlank { "N/A" })} | CVSS 4.0: ${f.cvss4Score?.let { "$it (${esc(f.cvss4Vector)})" } ?: "Unassigned"}</p>
              <p>${esc(f.description)}</p>
              <p><strong>Impact:</strong> ${esc(f.impact)} | <strong>Likelihood:</strong> ${esc(f.likelihood)}</p>
              <p><strong>Reproduction:</strong> ${esc(f.reproductionSteps)}</p>
            </div>
        """.trimIndent()
    }

    private fun esc(raw: String): String {
        return raw
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
    }

    private fun csv(value: String): String {
        val escaped = value.replace("\"", "\"\"")
        return "\"$escaped\""
    }
}
