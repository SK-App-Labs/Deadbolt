import Foundation
import Shared
import UIKit

/// Native iOS `UIGraphicsPDFRenderer` Emergency Kit PDF exporter implementing [SwiftEmergencyPdfDelegate].
///
/// Security invariants:
/// - NEVER renders the Master Password electronically; prints a 16x4 hand-writable grid instead.
/// - Renders optional 128-bit Secret Key UTF-8 bytes directly from `NSMutableData` via zero-copy
///   `CFStringCreateWithBytesNoCopy`, wiping `secretKeyFormattedUtf8` immediately after rendering.
/// - Deletes the staged temporary PDF immediately once the Files export picker finishes or cancels.
final class IosEmergencyKitPdfDelegateImpl: NSObject, SwiftEmergencyPdfDelegate {

    private var activeSession: PdfExportSession?

    func exportPdf(
        vaultName: String,
        generatedDateIso: String,
        kdfSummary: String,
        secretKeyFormattedUtf8: NSMutableData?,
        backupLocationHint: String,
        suggestedFileName: String,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("deadbolt-pdf-\(UUID().uuidString)", isDirectory: true)
            let sanitizedName = suggestedFileName.isEmpty
                ? "deadbolt-emergency-kit.pdf"
                : URL(fileURLWithPath: suggestedFileName).lastPathComponent
            let tempPdfUrl = tempDir.appendingPathComponent(sanitizedName)

            defer {
                if let secretKeyFormattedUtf8 {
                    crypto_wipe(secretKeyFormattedUtf8.mutableBytes, secretKeyFormattedUtf8.length)
                }
            }

            let bytesWritten: Int64
            do {
                try FileManager.default.createDirectory(
                    at: tempDir,
                    withIntermediateDirectories: true,
                    attributes: [.protectionKey: FileProtectionType.complete]
                )
                try Self.renderPdf(
                    to: tempPdfUrl,
                    vaultName: vaultName,
                    generatedDateIso: generatedDateIso,
                    kdfSummary: kdfSummary,
                    secretKeyFormattedUtf8: secretKeyFormattedUtf8,
                    backupLocationHint: backupLocationHint
                )
                let attrs = try FileManager.default.attributesOfItem(atPath: tempPdfUrl.path)
                bytesWritten = (attrs[.size] as? NSNumber)?.int64Value ?? 0
            } catch {
                DeadboltSecureFileWiper.secureRemove(at: tempDir)
                completion(
                    SwiftDocumentOpResult(
                        status: .error,
                        displayName: nil,
                        bytesWritten: 0,
                        data: nil,
                        maxBytes: 0,
                        message: "Failed to render Emergency Kit PDF: \(error.localizedDescription)"
                    )
                )
                return
            }

            DispatchQueue.main.async {
                guard let self else {
                    DeadboltSecureFileWiper.secureRemove(at: tempDir)
                    completion(
                        SwiftDocumentOpResult(
                            status: .error,
                            displayName: nil,
                            bytesWritten: 0,
                            data: nil,
                            maxBytes: 0,
                            message: "PDF bridge deallocated."
                        )
                    )
                    return
                }
                guard let presenter = IosDocumentPickerDelegateImpl.topViewController() else {
                    DeadboltSecureFileWiper.secureRemove(at: tempDir)
                    completion(
                        SwiftDocumentOpResult(
                            status: .error,
                            displayName: nil,
                            bytesWritten: 0,
                            data: nil,
                            maxBytes: 0,
                            message: "No active view controller to present PDF exporter."
                        )
                    )
                    return
                }

                let picker = UIDocumentPickerViewController(forExporting: [tempPdfUrl], asCopy: true)
                let session = PdfExportSession(
                    suggestedName: sanitizedName,
                    bytesWritten: bytesWritten,
                    cleanupDir: tempDir
                ) { [weak self] result in
                    self?.activeSession = nil
                    completion(result)
                }
                self.activeSession = session
                picker.delegate = session
                picker.presentationController?.delegate = session
                presenter.present(picker, animated: true)
            }
        }
    }

    private static func renderPdf(
        to url: URL,
        vaultName: String,
        generatedDateIso: String,
        kdfSummary: String,
        secretKeyFormattedUtf8: NSMutableData?,
        backupLocationHint: String
    ) throws {
        // US Letter dimensions (612 x 792 pt at 72 dpi), matching AndroidEmergencyKitPdfExporter.
        let pageRect = CGRect(x: 0, y: 0, width: 612, height: 792)
        let format = UIGraphicsPDFRendererFormat()
        format.documentInfo = [
            kCGPDFContextTitle as String: "Deadbolt Emergency Recovery Kit",
            kCGPDFContextCreator as String: "Deadbolt"
        ]
        let renderer = UIGraphicsPDFRenderer(bounds: pageRect, format: format)

        let pdfBytes = renderer.pdfData { context in
            context.beginPage()
            let cg = context.cgContext

            let inkDark = UIColor(red: 18/255, green: 24/255, blue: 38/255, alpha: 1)
            let inkBody = UIColor(red: 55/255, green: 65/255, blue: 81/255, alpha: 1)
            let inkMono = UIColor(red: 17/255, green: 24/255, blue: 39/255, alpha: 1)
            let strokeGray = UIColor(red: 107/255, green: 114/255, blue: 128/255, alpha: 1)
            let fillGray = UIColor(red: 243/255, green: 244/255, blue: 246/255, alpha: 1)

            let titleAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 22, weight: .bold),
                .foregroundColor: inkDark
            ]
            let headingAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 13, weight: .bold),
                .foregroundColor: inkDark
            ]
            let bodyAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 10.5, weight: .regular),
                .foregroundColor: inkBody
            ]
            let monoAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.monospacedSystemFont(ofSize: 13, weight: .regular),
                .foregroundColor: inkMono
            ]

            let left: CGFloat = 48
            let right: CGFloat = 564
            let width = right - left
            var y: CGFloat = 44

            ("DEADBOLT EMERGENCY RECOVERY KIT" as NSString).draw(at: CGPoint(x: left, y: y), withAttributes: titleAttrs)
            y += 30
            ("Vault: \(vaultName)   |   Generated: \(generatedDateIso)" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 16
            ("Format & KDF: \(kdfSummary)" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 18

            cg.setStrokeColor(strokeGray.cgColor)
            cg.setLineWidth(1.2)
            cg.move(to: CGPoint(x: left, y: y))
            cg.addLine(to: CGPoint(x: right, y: y))
            cg.strokePath()
            y += 22

            ("1. Offline Vault Format & Recovery Compatibility" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: headingAttrs)
            y += 20
            ("Your vault is stored in the open KDBX 4.1 format and can be unlocked offline with Deadbolt" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 15
            ("or any standards-compliant KDBX 4.1 client (such as KeePassXC when Secret Key is not enabled)." as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 15
            ("Backup Location Hint: \(backupLocationHint)" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 28

            ("2. 128-Bit Secret Key (Emergency Key)" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: headingAttrs)
            y += 18

            let boxRect = CGRect(x: left, y: y, width: width, height: 48)
            cg.setFillColor(fillGray.cgColor)
            cg.fill(boxRect)
            cg.setStrokeColor(strokeGray.cgColor)
            cg.stroke(boxRect, width: 1.2)

            if let secretNs = secretKeyFormattedUtf8, secretNs.length > 0 {
                autoreleasepool {
                    let bytesPtr = secretNs.bytes.assumingMemoryBound(to: UInt8.self)
                    if let cfStr = CFStringCreateWithBytesNoCopy(
                        kCFAllocatorDefault,
                        bytesPtr,
                        secretNs.length,
                        CFStringBuiltInEncodings.UTF8.rawValue,
                        false,
                        kCFAllocatorNull
                    ) {
                        let nsStr = cfStr as NSString
                        nsStr.draw(at: CGPoint(x: left + 14, y: y + 16), withAttributes: monoAttrs)
                    }
                }
            } else {
                ("Not enabled for this vault (Master Password only)." as NSString)
                    .draw(at: CGPoint(x: left + 14, y: y + 17), withAttributes: bodyAttrs)
            }
            y += 72

            ("3. Master Password (Write by Hand After Printing — Never Stored in PDF)" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: headingAttrs)
            y += 18
            ("Deadbolt never writes your Master Password into this PDF. Print this page first, then write it clearly below:" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
            y += 20

            let cols = 16
            let rows = 4
            let boxW = width / CGFloat(cols)
            let boxH: CGFloat = 34
            cg.setStrokeColor(strokeGray.cgColor)
            cg.setLineWidth(1.2)
            for r in 0..<rows {
                let rowTop = y + CGFloat(r) * (boxH + 10)
                for c in 0..<cols {
                    let bx = left + CGFloat(c) * boxW
                    cg.stroke(CGRect(x: bx, y: rowTop, width: boxW - 3, height: boxH))
                }
            }
            y += CGFloat(rows) * (boxH + 10) + 22

            ("4. Physical Storage & Zero-Trust Checklist" as NSString)
                .draw(at: CGPoint(x: left, y: y), withAttributes: headingAttrs)
            y += 20
            let checklist = [
                "[ ] Print this page directly on a trusted local printer and delete the exported PDF afterward.",
                "[ ] Write your Master Password cleanly in the boxes above with permanent ink.",
                "[ ] Store this sheet in a locked fireproof safe or safety deposit box separate from your phone.",
                "[ ] Keep a recent encrypted .kdbx backup on a secondary drive or cloud storage via Files export.",
                "[ ] Never photograph this completed sheet or store an unencrypted photo in your camera roll."
            ]
            for line in checklist {
                (line as NSString).draw(at: CGPoint(x: left, y: y), withAttributes: bodyAttrs)
                y += 18
            }
        }
        var mutablePdf = pdfBytes
        defer {
            mutablePdf.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
            }
        }
        try mutablePdf.write(to: url, options: [.atomic, .completeFileProtection])
    }
}

private final class PdfExportSession: NSObject, UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate {

    private let suggestedName: String
    private let bytesWritten: Int64
    private let cleanupDir: URL
    private let onComplete: (SwiftDocumentOpResult) -> Void
    private var completed = false
    private let lock = NSLock()

    init(
        suggestedName: String,
        bytesWritten: Int64,
        cleanupDir: URL,
        onComplete: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        self.suggestedName = suggestedName
        self.bytesWritten = bytesWritten
        self.cleanupDir = cleanupDir
        self.onComplete = onComplete
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        DeadboltSecureFileWiper.secureRemove(at: cleanupDir)
        let displayName = urls.first?.lastPathComponent ?? suggestedName
        finish(
            SwiftDocumentOpResult(
                status: .success,
                displayName: displayName,
                bytesWritten: bytesWritten,
                data: nil,
                maxBytes: 0,
                message: nil
            )
        )
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        DeadboltSecureFileWiper.secureRemove(at: cleanupDir)
        finish(SwiftDocumentOpResult(status: .cancelled, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: nil))
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        DeadboltSecureFileWiper.secureRemove(at: cleanupDir)
        finish(SwiftDocumentOpResult(status: .cancelled, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: nil))
    }

    private func finish(_ result: SwiftDocumentOpResult) {
        lock.lock()
        let shouldFire = !completed
        completed = true
        lock.unlock()
        if shouldFire {
            onComplete(result)
        }
    }
}
