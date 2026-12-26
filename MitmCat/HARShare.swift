import UIKit

extension UIViewController {
    /// Builds a HAR archive off the main actor, then presents a share sheet for
    /// the resulting `.har` file. Shows a brief blocking spinner because
    /// fetching full bodies from the proxy can take a moment.
    @MainActor
    func presentHARExport(
        captures: [Capture],
        fileName: String,
        store: CaptureStore,
        barButtonItem: UIBarButtonItem? = nil,
        sourceView: UIView? = nil
    ) {
        guard !captures.isEmpty else {
            presentHARError("There are no captures to export.")
            return
        }
        let progress = UIAlertController(title: nil, message: "Preparing HAR…", preferredStyle: .alert)
        present(progress, animated: true)

        Task { @MainActor in
            let url = await store.writeHAR(captures, name: fileName)
            progress.dismiss(animated: true) { [weak self] in
                guard let self else { return }
                guard let url else {
                    self.presentHARError("Could not build the HAR file.")
                    return
                }
                let activity = UIActivityViewController(activityItems: [url], applicationActivities: nil)
                if let popover = activity.popoverPresentationController {
                    popover.barButtonItem = barButtonItem
                    if barButtonItem == nil {
                        popover.sourceView = sourceView ?? self.view
                        popover.sourceRect = sourceView?.bounds
                            ?? CGRect(x: self.view.bounds.midX, y: self.view.bounds.midY, width: 1, height: 1)
                    }
                }
                self.present(activity, animated: true)
            }
        }
    }

    @MainActor
    private func presentHARError(_ message: String) {
        let alert = UIAlertController(title: "Export Failed", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        present(alert, animated: true)
    }
}

enum HARFileName {
    static func forCapture(_ c: Capture) -> String {
        "mitmcat-\(c.method)-\(c.host)-\(c.id)"
    }

    static func forSession(_ session: CaptureSession) -> String {
        "mitmcat-session-\(session.formattedCompactDateTime)"
    }

    static let liveSession = "mitmcat-live"
}
