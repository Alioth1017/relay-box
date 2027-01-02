import SwiftUI
@preconcurrency import AVFoundation
import CoreImage
import PhotosUI

#if canImport(UIKit)
import UIKit

struct QRScannerView: View {
    var didFindCode: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @EnvironmentObject private var themeManager: ThemeManager

    @State private var authorizationStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var showNoQRToast = false
    private let toggleCameraNotification = Notification.Name("QRScannerToggleCamera")

    nonisolated static func detectQRCode(in imageData: Data) -> String? {
        guard let ciImage = CIImage(data: imageData) else { return nil }
        let context = CIContext()
        guard let detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: context,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        ) else { return nil }

        func extractFirstPayload(from features: [CIFeature]) -> String? {
            for feature in features {
                if let qr = feature as? CIQRCodeFeature,
                   let message = qr.messageString?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !message.isEmpty {
                    return message
                }
            }
            return nil
        }

        if let payload = extractFirstPayload(from: detector.features(in: ciImage)) {
            return payload
        }
        if let orientation = ciImage.properties[kCGImagePropertyOrientation as String] {
            let orientedFeatures = detector.features(in: ciImage, options: [CIDetectorImageOrientation: orientation])
            if let payload = extractFirstPayload(from: orientedFeatures) {
                return payload
            }
        }
        let expandedExtent = ciImage.extent.insetBy(dx: -24, dy: -24)
        let whiteBackground = CIImage(color: .white).cropped(to: expandedExtent)
        let padded = ciImage.composited(over: whiteBackground)
        return extractFirstPayload(from: detector.features(in: padded))
    }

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
                    HStack(spacing: 10) {
                        controlButton(systemName: "xmark") { dismiss() }
                        Spacer()
                        PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                            Image(systemName: "photo.on.rectangle.angled")
                                .font(.system(size: 16, weight: .bold))
                                .foregroundStyle(.white)
                                .frame(width: 42, height: 42)
                                .background(Circle().fill(Color.black.opacity(0.55)))
                        }
                        .accessibilityLabel(L("scan_qr_from_photos"))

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
                    PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                        Label(L("scan_qr_from_photos"), systemImage: "photo.on.rectangle.angled")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(Color.white)
                            .padding(.horizontal, 20)
                            .padding(.vertical, 11)
                            .background(Capsule().fill(HiddifyPalette.brandGradient))
                    }
                    Button(L("cancel")) { dismiss() }
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(24)
            }
        }
        .toast(isPresented: $showNoQRToast, message: L("qr_not_found_in_image"), type: .error)
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem else { return }
            Task { @MainActor in
                defer { selectedPhotoItem = nil }
                guard let data = try? await newItem.loadTransferable(type: Data.self),
                      let code = Self.detectQRCode(in: data) else {
                    HiddifyHaptics.notify(.error)
                    showNoQRToast = true
                    return
                }
                HiddifyHaptics.notify(.success)
                let handler = didFindCode
                dismiss()
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(320))
                    handler(code)
                }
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
                let handler = parent.didFindCode
                parent.onDismiss()
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(320))
                    handler(stringValue)
                }
            }
        }
    }
}

final class ScannerViewController: UIViewController {
    private let sessionQueue = DispatchQueue(label: "io.github.alioth1017.relaybox.ios.qrscanner.session", qos: .userInitiated)
    private var captureSession: AVCaptureSession?
    nonisolated(unsafe) private var deinitCaptureSession: AVCaptureSession?
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var rotationCoordinator: AVCaptureDevice.RotationCoordinator?
    private var rotationObservation: NSKeyValueObservation?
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
        configureRotationCoordinator(for: videoCaptureDevice, previewLayer: layer)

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

    private func configureRotationCoordinator(for device: AVCaptureDevice, previewLayer: AVCaptureVideoPreviewLayer) {
        rotationObservation?.invalidate()
        let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: previewLayer)
        rotationCoordinator = coordinator
        applyRotationAngle(coordinator.videoRotationAngleForHorizonLevelPreview)
        rotationObservation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.new]) { [weak self] coord, _ in
            let angle = coord.videoRotationAngleForHorizonLevelPreview
            DispatchQueue.main.async {
                self?.applyRotationAngle(angle)
            }
        }
    }

    private func applyRotationAngle(_ angle: CGFloat) {
        guard let connection = previewLayer?.connection,
              connection.isVideoRotationAngleSupported(angle) else { return }
        connection.videoRotationAngle = angle
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        if let coordinator = rotationCoordinator {
            applyRotationAngle(coordinator.videoRotationAngleForHorizonLevelPreview)
        }
        previewLayer?.frame = view.layer.bounds
    }

    override var prefersStatusBarHidden: Bool { true }
    override var supportedInterfaceOrientations: UIInterfaceOrientationMask { .all }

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
