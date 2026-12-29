import SwiftUI
@preconcurrency import AVFoundation

#if canImport(UIKit)
import UIKit

struct QRScannerView: View {
    var didFindCode: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var authorizationStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    private let toggleCameraNotification = Notification.Name("QRScannerToggleCamera")

    var body: some View {
        ZStack {
            if authorizationStatus == .authorized {
                QRScannerWrapper(
                    didFindCode: didFindCode,
                    onDismiss: { dismiss() },
                    toggleCameraNotification: toggleCameraNotification
                )
                .ignoresSafeArea()

                // Hiddify subtle viewfinder overlay
                VStack(spacing: 18) {
                    Spacer()
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .strokeBorder(
                            LinearGradient(
                                colors: [HiddifyPalette.brandIndigo, HiddifyPalette.connectedEmerald],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            ),
                            lineWidth: 3
                        )
                        .frame(width: 240, height: 240)
                        .background(Color.clear)
                    Text(L("scan_qr_hint"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .background(Capsule().fill(Color.black.opacity(0.55)))
                    Spacer()
                }
                .allowsHitTesting(false)

                VStack {
                    HStack {
                        controlButton(systemName: "xmark") { dismiss() }
                        Spacer()
                        controlButton(systemName: "arrow.triangle.2.circlepath.camera.fill") {
                            NotificationCenter.default.post(name: toggleCameraNotification, object: nil)
                        }
                    }
                    .padding(18)
                    Spacer()
                }
            } else {
                HiddifyPalette.canvas(colorScheme, trueBlack: themeManager.isTrueBlack)
                    .ignoresSafeArea()

                VStack(spacing: 16) {
                    HiddifyEmptyStateView(
                        icon: "camera.fill",
                        title: L("camera_permission_denied"),
                        subtitle: L("camera_permission_denied_detail"),
                        tint: HiddifyPalette.connectingAmber,
                        actionTitle: L("settings")
                    ) {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url)
                        }
                    }
                    Button(L("cancel")) { dismiss() }
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(24)
            }
        }
        .task {
            if authorizationStatus == .notDetermined {
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                authorizationStatus = granted ? .authorized : .denied
            }
        }
    }

    private func controlButton(systemName: String, action: @escaping () -> Void) -> some View {
        Button {
            HiddifyHaptics.impact(.light)
            action()
        } label: {
            Image(systemName: systemName)
                .font(.system(size: 16, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: 42, height: 42)
                .background(Circle().fill(Color.black.opacity(0.55)))
        }
        .buttonStyle(.plain)
    }
}

struct QRScannerWrapper: UIViewControllerRepresentable {
    var didFindCode: (String) -> Void
    var onDismiss: () -> Void
    var toggleCameraNotification: Notification.Name

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.delegate = context.coordinator
        vc.toggleCameraNotification = toggleCameraNotification
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    @MainActor
    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let parent: QRScannerWrapper
        private var hasScanned = false

        init(_ parent: QRScannerWrapper) {
            self.parent = parent
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard let readable = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  let stringValue = readable.stringValue else {
                return
            }
            MainActor.assumeIsolated {
                guard !hasScanned else { return }
                hasScanned = true
                HiddifyHaptics.notify(.success)
                AudioServicesPlaySystemSound(SystemSoundID(kSystemSoundID_Vibrate))
                parent.didFindCode(stringValue)
                parent.onDismiss()
            }
        }
    }
}

final class ScannerViewController: UIViewController {
    private let sessionQueue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.qrscanner.session", qos: .userInitiated)
    private var captureSession: AVCaptureSession?
    nonisolated(unsafe) private var deinitCaptureSession: AVCaptureSession?
    private var previewLayer: AVCaptureVideoPreviewLayer?
    weak var delegate: AVCaptureMetadataOutputObjectsDelegate?
    var toggleCameraNotification: Notification.Name?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        let session = AVCaptureSession()
        let discoverySession = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera],
            mediaType: .video,
            position: .unspecified
        )

        guard let videoCaptureDevice = discoverySession.devices.first,
              let videoInput = try? AVCaptureDeviceInput(device: videoCaptureDevice),
              session.canAddInput(videoInput) else {
            presentUnsupportedAlert()
            return
        }
        session.addInput(videoInput)

        let metadataOutput = AVCaptureMetadataOutput()
        guard session.canAddOutput(metadataOutput) else {
            presentUnsupportedAlert()
            return
        }
        session.addOutput(metadataOutput)
        metadataOutput.setMetadataObjectsDelegate(delegate, queue: .main)
        metadataOutput.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.frame = view.layer.bounds
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)

        self.captureSession = session
        self.deinitCaptureSession = session
        self.previewLayer = layer

        sessionQueue.async { [weak session] in
            session?.startRunning()
        }

        if let notificationName = toggleCameraNotification {
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(switchCamera),
                name: notificationName,
                object: nil
            )
        }
    }

    @objc private func switchCamera() {
        guard let session = captureSession else { return }
        sessionQueue.async {
            session.beginConfiguration()
            defer { session.commitConfiguration() }

            guard let currentInput = session.inputs.first as? AVCaptureDeviceInput else { return }
            session.removeInput(currentInput)

            let newPosition: AVCaptureDevice.Position = currentInput.device.position == .back ? .front : .back
            let discovery = AVCaptureDevice.DiscoverySession(
                deviceTypes: [.builtInWideAngleCamera],
                mediaType: .video,
                position: .unspecified
            )

            var newDevice = discovery.devices.first(where: { $0.position == newPosition })
            if newDevice == nil, let idx = discovery.devices.firstIndex(of: currentInput.device), !discovery.devices.isEmpty {
                newDevice = discovery.devices[(idx + 1) % discovery.devices.count]
            }

            if let device = newDevice,
               let newInput = try? AVCaptureDeviceInput(device: device),
               session.canAddInput(newInput) {
                session.addInput(newInput)
            } else if session.canAddInput(currentInput) {
                session.addInput(currentInput)
            }
        }
    }

    private func presentUnsupportedAlert() {
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated {
                guard let self else { return }
                let ac = UIAlertController(
                    title: L("scanning_not_supported"),
                    message: L("scanning_not_supported_detail"),
                    preferredStyle: .alert
                )
                ac.addAction(UIAlertAction(title: L("ok"), style: .default))
                if self.view.window != nil {
                    self.present(ac, animated: true)
                }
            }
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        guard let session = captureSession else { return }
        sessionQueue.async { [weak session] in
            guard let session, !session.isRunning else { return }
            session.startRunning()
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        guard let session = captureSession else { return }
        sessionQueue.async { [weak session] in
            guard let session, session.isRunning else { return }
            session.stopRunning()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        if let connection = previewLayer?.connection {
            let angle: CGFloat
            switch UIDevice.current.orientation {
            case .portrait: angle = 90
            case .landscapeRight: angle = 180
            case .landscapeLeft: angle = 0
            case .portraitUpsideDown: angle = 270
            default: angle = 90
            }
            if connection.isVideoRotationAngleSupported(angle) {
                connection.videoRotationAngle = angle
            }
        }
        previewLayer?.frame = view.layer.bounds
    }

    override var prefersStatusBarHidden: Bool { true }
    override var supportedInterfaceOrientations: UIInterfaceOrientationMask { .portrait }

    deinit {
        NotificationCenter.default.removeObserver(self)
        if let session = deinitCaptureSession {
            sessionQueue.async {
                if session.isRunning {
                    session.stopRunning()
                }
            }
        }
    }
}
#else
struct QRScannerView: View {
    var didFindCode: (String) -> Void
    var body: some View {
        Text(L("qr_not_supported_macos"))
    }
}
#endif
