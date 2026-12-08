import Foundation
import Shared
import UIKit
import UniformTypeIdentifiers

/// Native iOS `UIDocumentPickerViewController` bridge implementing [SwiftDocumentDelegate].
///
/// Security & lifecycle invariants:
/// - Export writes to an isolated UUID directory inside `temporaryDirectory` and deletes it immediately
///   upon completion, cancellation, or swipe dismissal.
/// - Import reads on a background queue, checks file size against `maxBytes` before loading, cleans up
///   any temporary `asCopy` file, and wipes intermediate buffers.
final class IosDocumentPickerDelegateImpl: NSObject, SwiftDocumentDelegate {

    private var activeSession: PickerSession?

    func exportEncryptedVault(
        suggestedFileName: String,
        payload: Data,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self else {
                completion(SwiftDocumentOpResult(status: .error, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: "Bridge deallocated."))
                return
            }
            self.presentExportPickerOnMain(suggestedFileName: suggestedFileName, payload: payload, completion: completion)
        }
    }

    func importEncryptedVault(
        maxBytes: Int32,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        presentImportPicker(maxBytes: maxBytes, completion: completion)
    }

    func importKeyFile(
        maxBytes: Int32,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        presentImportPicker(maxBytes: maxBytes, completion: completion)
    }

    func importAttachment(
        maxBytes: Int32,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        presentImportPicker(maxBytes: maxBytes, completion: completion)
    }

    func exportAttachment(
        suggestedFileName: String,
        payload: NSMutableData,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self else {
                completion(SwiftDocumentOpResult(status: .error, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: "Bridge deallocated."))
                return
            }
            var raw = Data(bytes: payload.bytes, count: payload.length)
            self.presentExportPickerOnMain(suggestedFileName: suggestedFileName, payload: raw, completion: completion)
            raw.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
            }
        }
    }

    private func presentExportPickerOnMain(
        suggestedFileName: String,
        payload: Data,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        guard let presenter = Self.topViewController() else {
            completion(SwiftDocumentOpResult(status: .error, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: "No active view controller to present document picker."))
            return
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("deadbolt-export-\(UUID().uuidString)", isDirectory: true)
        let sanitizedName = suggestedFileName.isEmpty ? "vault.kdbx" : URL(fileURLWithPath: suggestedFileName).lastPathComponent
        let tempFile = tempDir.appendingPathComponent(sanitizedName)

        do {
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            try payload.write(to: tempFile, options: [.atomic, .completeFileProtection])
        } catch {
            try? FileManager.default.removeItem(at: tempDir)
            completion(
                SwiftDocumentOpResult(
                    status: .error,
                    displayName: nil,
                    bytesWritten: 0,
                    data: nil,
                    maxBytes: 0,
                    message: "Failed to stage export file: \(error.localizedDescription)"
                )
            )
            return
        }

        let picker = UIDocumentPickerViewController(forExporting: [tempFile], asCopy: true)
        let session = PickerSession(
            mode: .export(
                suggestedName: sanitizedName,
                bytesWritten: Int64(payload.count),
                cleanupDir: tempDir
            ),
            onComplete: { [weak self] result in
                self?.activeSession = nil
                completion(result)
            }
        )
        self.activeSession = session
        picker.delegate = session
        picker.presentationController?.delegate = session
        presenter.present(picker, animated: true)
    }

    private func presentImportPicker(
        maxBytes: Int32,
        completion: @escaping (SwiftDocumentOpResult) -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self else {
                completion(SwiftDocumentOpResult(status: .error, displayName: nil, bytesWritten: 0, data: nil, maxBytes: maxBytes, message: "Bridge deallocated."))
                return
            }
            guard let presenter = Self.topViewController() else {
                completion(SwiftDocumentOpResult(status: .error, displayName: nil, bytesWritten: 0, data: nil, maxBytes: maxBytes, message: "No active view controller to present document picker."))
                return
            }

            let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.data, .item], asCopy: true)
            picker.allowsMultipleSelection = false
            let session = PickerSession(
                mode: .importFile(maxBytes: Int(maxBytes)),
                onComplete: { [weak self] result in
                    self?.activeSession = nil
                    completion(result)
                }
            )
            self.activeSession = session
            picker.delegate = session
            picker.presentationController?.delegate = session
            presenter.present(picker, animated: true)
        }
    }

    static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first
        guard let root = activeScene?.windows.first(where: { $0.isKeyWindow })?.rootViewController
            ?? activeScene?.windows.first?.rootViewController else {
            return nil
        }
        var current = root
        while let presented = current.presentedViewController {
            current = presented
        }
        return current
    }
}

private final class PickerSession: NSObject, UIDocumentPickerDelegate, UIAdaptivePresentationControllerDelegate {

    enum Mode {
        case export(suggestedName: String, bytesWritten: Int64, cleanupDir: URL)
        case importFile(maxBytes: Int)
    }

    private let mode: Mode
    private let onComplete: (SwiftDocumentOpResult) -> Void
    private var completed = false
    private let lock = NSLock()

    init(mode: Mode, onComplete: @escaping (SwiftDocumentOpResult) -> Void) {
        self.mode = mode
        self.onComplete = onComplete
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        switch mode {
        case let .export(suggestedName, bytesWritten, cleanupDir):
            try? FileManager.default.removeItem(at: cleanupDir)
            let pickedName = urls.first?.lastPathComponent ?? suggestedName
            finish(
                SwiftDocumentOpResult(
                    status: .success,
                    displayName: pickedName,
                    bytesWritten: bytesWritten,
                    data: nil,
                    maxBytes: 0,
                    message: nil
                )
            )

        case let .importFile(maxBytes):
            guard let url = urls.first else {
                finish(SwiftDocumentOpResult(status: .cancelled, displayName: nil, bytesWritten: 0, data: nil, maxBytes: Int32(maxBytes), message: nil))
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let accessed = url.startAccessingSecurityScopedResource()
                defer {
                    if accessed { url.stopAccessingSecurityScopedResource() }
                    let tempPath = FileManager.default.temporaryDirectory.standardizedFileURL.path
                    if url.standardizedFileURL.path.hasPrefix(tempPath) {
                        try? FileManager.default.removeItem(at: url)
                    }
                }

                let displayName = url.lastPathComponent
                do {
                    let values = try url.resourceValues(forKeys: [.fileSizeKey])
                    if let fileSize = values.fileSize, fileSize > maxBytes {
                        self.finish(
                            SwiftDocumentOpResult(
                                status: .fileTooLarge,
                                displayName: displayName,
                                bytesWritten: 0,
                                data: nil,
                                maxBytes: Int32(maxBytes),
                                message: "File exceeds maximum allowed size (\(maxBytes) bytes)."
                            )
                        )
                        return
                    }

                    var raw = try Data(contentsOf: url, options: [.mappedIfSafe])
                    defer {
                        raw.withUnsafeMutableBytes { buf in
                            if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
                        }
                    }

                    if raw.count > maxBytes {
                        self.finish(
                            SwiftDocumentOpResult(
                                status: .fileTooLarge,
                                displayName: displayName,
                                bytesWritten: 0,
                                data: nil,
                                maxBytes: Int32(maxBytes),
                                message: "File exceeds maximum allowed size (\(maxBytes) bytes)."
                            )
                        )
                        return
                    }

                    let mutable = NSMutableData(data: raw)
                    self.finish(
                        SwiftDocumentOpResult(
                            status: .success,
                            displayName: displayName,
                            bytesWritten: Int64(mutable.length),
                            data: mutable,
                            maxBytes: Int32(maxBytes),
                            message: nil
                        )
                    )
                } catch {
                    self.finish(
                        SwiftDocumentOpResult(
                            status: .error,
                            displayName: displayName,
                            bytesWritten: 0,
                            data: nil,
                            maxBytes: Int32(maxBytes),
                            message: error.localizedDescription
                        )
                    )
                }
            }
        }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        cleanupExportIfNeeded()
        finish(SwiftDocumentOpResult(status: .cancelled, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: nil))
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        cleanupExportIfNeeded()
        finish(SwiftDocumentOpResult(status: .cancelled, displayName: nil, bytesWritten: 0, data: nil, maxBytes: 0, message: nil))
    }

    private func cleanupExportIfNeeded() {
        if case let .export(_, _, cleanupDir) = mode {
            try? FileManager.default.removeItem(at: cleanupDir)
        }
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
