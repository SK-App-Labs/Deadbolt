package com.skal.deadbolt.core.platform.emergency

import android.content.Context
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import com.skal.deadbolt.core.platform.storage.AndroidDocumentBridge
import com.skal.deadbolt.core.platform.storage.DocumentExportResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Renders a clean single-page printable Deadbolt Emergency Kit PDF using built-in
 * `android.graphics.pdf.PdfDocument` and writes it straight into a SAF `ACTION_CREATE_DOCUMENT`
 * stream — leaving ZERO unencrypted PDF files in app storage or cache.
 */
class AndroidEmergencyKitPdfExporter(
    private val appContext: Context,
    private val documentBridge: AndroidDocumentBridge
) : EmergencyKitPdfExporter {

    override suspend fun exportPdf(
        data: EmergencyKitData,
        suggestedFileName: String
    ): DocumentExportResult {
        val uri = documentBridge.launchCreateDocumentWithExemption(
            mimeType = "application/pdf",
            suggestedFileName = suggestedFileName
        ) ?: return DocumentExportResult.Cancelled

        return withContext(Dispatchers.IO) {
            val pdf = PdfDocument()
            try {
                renderSinglePage(pdf, data)
                val outStream = appContext.contentResolver.openOutputStream(uri, "wt")
                    ?: return@withContext DocumentExportResult.Error("Unable to open PDF output stream.")

                val bytesWritten = outStream.use { os ->
                    val counter = CountingOutputStream(os)
                    pdf.writeTo(counter)
                    os.flush()
                    counter.count
                }
                val displayName = documentBridge.resolveDisplayName(uri) ?: suggestedFileName
                DocumentExportResult.Success(displayName = displayName, bytesWritten = bytesWritten)
            } catch (e: Throwable) {
                DocumentExportResult.Error(e.message ?: "Failed to generate Emergency Kit PDF.")
            } finally {
                pdf.close()
            }
        }
    }

    private fun renderSinglePage(pdf: PdfDocument, data: EmergencyKitData) {
        // US Letter / A4-printable safe dimensions (612 x 792 pt at 72 dpi)
        val pageInfo = PdfDocument.PageInfo.Builder(612, 792, 1).create()
        val page = pdf.startPage(pageInfo)
        val canvas = page.canvas

        val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(18, 24, 38)
            textSize = 22f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val headingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(18, 24, 38)
            textSize = 13f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(55, 65, 81)
            textSize = 10.5f
            typeface = Typeface.SANS_SERIF
        }
        val monoPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(17, 24, 39)
            textSize = 13f
            typeface = Typeface.MONOSPACE
        }
        val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(107, 114, 128)
            style = Paint.Style.STROKE
            strokeWidth = 1.2f
        }
        val lightFillPaint = Paint().apply {
            color = Color.rgb(243, 244, 246)
            style = Paint.Style.FILL
        }

        val left = 48f
        val right = 564f
        var y = 60f

        // 1. Header
        canvas.drawText("DEADBOLT EMERGENCY RECOVERY KIT", left, y, titlePaint)
        y += 20f
        canvas.drawText("Vault: ${data.vaultName}   |   Generated: ${data.generatedDateIso}", left, y, bodyPaint)
        y += 16f
        canvas.drawText("Format & KDF: ${data.kdfSummary}", left, y, bodyPaint)
        y += 14f
        canvas.drawLine(left, y, right, y, borderPaint)
        y += 26f

        // 2. Recovery Overview
        canvas.drawText("1. Offline Vault Format & Recovery Compatibility", left, y, headingPaint)
        y += 18f
        canvas.drawText(
            "Your vault is stored in the open KDBX 4.1 format and can be unlocked offline with Deadbolt",
            left,
            y,
            bodyPaint
        )
        y += 15f
        canvas.drawText(
            "or any standards-compliant KDBX 4.1 client (such as KeePassXC when Secret Key is not enabled).",
            left,
            y,
            bodyPaint
        )
        y += 15f
        canvas.drawText("Backup Location Hint: ${data.backupLocationHint}", left, y, bodyPaint)
        y += 28f

        // 3. Optional 128-bit Secret Key (rendered directly from CharArray without String allocation)
        canvas.drawText("2. 128-Bit Secret Key (Emergency Key)", left, y, headingPaint)
        y += 14f
        canvas.drawRect(left, y, right, y + 48f, lightFillPaint)
        canvas.drawRect(left, y, right, y + 48f, borderPaint)
        val secretKey = data.secretKeyFormatted
        if (secretKey != null) {
            val chars = secretKey.copyChars()
            try {
                canvas.drawText(chars, 0, chars.size, left + 14f, y + 29f, monoPaint)
            } finally {
                chars.fill('\u0000')
            }
        } else {
            canvas.drawText("Not enabled for this vault (Master Password only).", left + 14f, y + 29f, bodyPaint)
        }
        y += 74f

        // 4. Hand-Writable Master Password Grid (NEVER populated electronically)
        canvas.drawText("3. Master Password (Write by Hand After Printing — Never Stored in PDF)", left, y, headingPaint)
        y += 16f
        canvas.drawText(
            "Deadbolt never writes your Master Password into this PDF. Print this page first, then write it clearly below:",
            left,
            y,
            bodyPaint
        )
        y += 18f

        val cols = 16
        val rows = 4
        val boxW = (right - left) / cols
        val boxH = 34f
        for (r in 0 until rows) {
            val rowTop = y + r * (boxH + 10f)
            for (c in 0 until cols) {
                val bx = left + c * boxW
                canvas.drawRect(bx, rowTop, bx + boxW - 3f, rowTop + boxH, borderPaint)
            }
        }
        y += rows * (boxH + 10f) + 22f

        // 5. Physical Storage Checklist
        canvas.drawText("4. Physical Storage & Zero-Trust Checklist", left, y, headingPaint)
        y += 18f
        val checklist = listOf(
            "[ ] Print this page directly on a trusted local printer and delete the exported PDF afterward.",
            "[ ] Write your Master Password cleanly in the boxes above with permanent ink.",
            "[ ] Store this sheet in a locked fireproof safe or safety deposit box separate from your phone.",
            "[ ] Keep a recent encrypted .kdbx backup on a secondary drive or cloud storage via SAF export.",
            "[ ] Never photograph this completed sheet or store an unencrypted photo in your camera roll."
        )
        for (line in checklist) {
            canvas.drawText(line, left, y, bodyPaint)
            y += 18f
        }

        pdf.finishPage(page)
    }

    private class CountingOutputStream(
        private val delegate: java.io.OutputStream
    ) : java.io.OutputStream() {
        var count: Long = 0L
            private set

        override fun write(b: Int) {
            delegate.write(b)
            count++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            delegate.write(b, off, len)
            count += len.toLong()
        }

        override fun flush() = delegate.flush()
    }
}
