import Shared
import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass

struct ComposeView: UIViewControllerRepresentable {
    func makeUIViewController(context: Self.Context) -> UIViewController {
        let controller = MainViewControllerKt.MainViewController()
        let touchObserver = InteractionTouchRecognizer(target: nil, action: nil)
        touchObserver.cancelsTouchesInView = false
        touchObserver.delaysTouchesBegan = false
        touchObserver.delaysTouchesEnded = false
        touchObserver.delegate = context.coordinator
        controller.view.addGestureRecognizer(touchObserver)
        return controller
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Self.Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            true
        }
    }
}

private final class InteractionTouchRecognizer: UIGestureRecognizer {
    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        IosDeadboltContainerFactory.shared.onUserInteraction()
        state = .failed
    }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var showPrivacyShield = false

    var body: some View {
        ZStack {
            ComposeView()
                .ignoresSafeArea()

            if showPrivacyShield {
                PrivacyShieldView()
                    .ignoresSafeArea()
                    .transition(.opacity)
            }
        }
        .onChange(of: scenePhase) { newPhase in
            switch newPhase {
            case .inactive:
                if !IosDeadboltContainerFactory.shared.isSystemDialogExempt() {
                    showPrivacyShield = true
                }
            case .background:
                if !IosDeadboltContainerFactory.shared.isSystemDialogExempt() {
                    showPrivacyShield = true
                }
                IosDeadboltContainerFactory.shared.onSceneBackgrounded()
            case .active:
                showPrivacyShield = false
                IosDeadboltContainerFactory.shared.onSceneForegrounded()
            @unknown default:
                break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
            if !IosDeadboltContainerFactory.shared.isSystemDialogExempt() {
                showPrivacyShield = true
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
            if !IosDeadboltContainerFactory.shared.isSystemDialogExempt() {
                showPrivacyShield = true
            }
            IosDeadboltContainerFactory.shared.onSceneBackgrounded()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            showPrivacyShield = false
            IosDeadboltContainerFactory.shared.onSceneForegrounded()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) { _ in
            showPrivacyShield = true
            IosDeadboltContainerFactory.shared.onProtectedDataUnavailable()
        }
    }
}

private struct PrivacyShieldView: View {
    var body: some View {
        ZStack {
            VisualEffectBlur(effect: UIBlurEffect(style: .systemUltraThinMaterialDark))
            Color.black.opacity(0.45)

            VStack(spacing: 14) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 52, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Deadbolt")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.white)
                Text("Vault Protected")
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.78))
            }
        }
    }
}

private struct VisualEffectBlur: UIViewRepresentable {
    let effect: UIVisualEffect

    func makeUIView(context: Context) -> UIVisualEffectView {
        UIVisualEffectView(effect: effect)
    }

    func updateUIView(_ uiView: UIVisualEffectView, context: Context) {
        uiView.effect = effect
    }
}
