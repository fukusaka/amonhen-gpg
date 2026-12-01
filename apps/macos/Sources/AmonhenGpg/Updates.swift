import AppKit
import Sparkle
import SwiftUI

/// 自動更新（Sparkle）。正式版は正式版の、snapshot は snapshot の appcast を見る（Info.plist の SUFeedURL。
/// scripts/package-app.sh が書く）。自動で確かめるかは、Sparkle が 2 回目の起動で尋ねる。
///
/// 動かすのは、Info.plist に SUFeedURL のある .app として起動したときだけ（開発中の実行ファイル、撮影では動かさない）。
@Observable
final class Updates {
    @ObservationIgnored private let controller: SPUStandardUpdaterController?
    @ObservationIgnored private var observation: NSKeyValueObservation?
    /// いま確かめられるか（確かめている途中は false）。
    private(set) var canCheck = false

    init(enabled: Bool) {
        guard enabled, Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil else {
            controller = nil
            return
        }
        let controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
        self.controller = controller
        // Sparkle は主スレッドで知らせる。
        observation = controller.updater.observe(\.canCheckForUpdates, options: [.initial, .new]) { [weak self] updater, _ in
            MainActor.assumeIsolated { self?.canCheck = updater.canCheckForUpdates }
        }
    }

    /// 更新を使えるか（.app でないときは、メニューと設定に出さない）。
    var available: Bool { controller != nil }

    /// 1 日に 1 回、自動で確かめるか。
    var automaticallyChecks: Bool {
        get { controller?.updater.automaticallyChecksForUpdates ?? false }
        set { controller?.updater.automaticallyChecksForUpdates = newValue }
    }

    /// 新しい版を確かめる（見つかれば、Sparkle の窓で入れるか尋ねる）。
    func check() {
        controller?.checkForUpdates(nil)
    }
}

/// アプリのメニューの「アップデートを確認…」。
struct UpdateCommands: Commands {
    let updates: Updates

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if updates.available {
                Button(L("Check for Updates…"), action: updates.check)
                    .disabled(!updates.canCheck)
            }
        }
    }
}

/// 設定の「アップデート」。
struct UpdatesSection: View {
    let updates: Updates
    @State private var automatic: Bool

    init(updates: Updates) {
        self.updates = updates
        _automatic = State(initialValue: updates.automaticallyChecks)
    }

    var body: some View {
        Section(L("Updates")) {
            Toggle(L("Check for updates automatically"), isOn: Binding(
                get: { automatic },
                set: { value in
                    automatic = value
                    updates.automaticallyChecks = value
                }
            ))
            LabeledContent(L("Version")) {
                Text(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—")
                    .textSelection(.enabled)
            }
            HStack {
                Spacer()
                Button(L("Check Now"), action: updates.check)
                    .disabled(!updates.canCheck)
            }
            Text(L("Checks once a day for a newer version on GitHub and asks before installing it."))
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }
}
