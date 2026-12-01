// swift-tools-version: 6.2
import PackageDescription

// Rust のコア（crates/ffi）を静的ライブラリとしてリンクする。先に scripts/build-core.sh を実行すること
// （UniFFI の生成したヘッダーと Swift のコードもそこで作る）。
let coreLibDir = Context.packageDirectory + "/../../target/release"

let package = Package(
    name: "AmonhenGpg",
    platforms: [.macOS("14.4")],
    products: [
        .library(name: "AmonhenGpgKit", targets: ["AmonhenGpgKit"]),
        .executable(name: "AmonhenGpg", targets: ["AmonhenGpg"]),
    ],
    dependencies: [
        // 自動更新（Sparkle 2）。配るアプリに Sparkle.framework を入れ、署名する（scripts/compile-app.sh・package-app.sh）。
        .package(url: "https://github.com/sparkle-project/Sparkle", exact: "2.10.1"),
    ],
    targets: [
        .systemLibrary(name: "CAmonhenGpg", path: "Sources/CAmonhenGpg"),
        .target(
            name: "AmonhenGpgKit",
            dependencies: ["CAmonhenGpg"],
            // -l では同じ場所の動的ライブラリ（バインディングの生成に使う）が選ばれ、アプリが target/ を指してしまうので、
            // 静的ライブラリをじかに渡す。
            linkerSettings: [
                .unsafeFlags([coreLibDir + "/libamonhen_gpg_ffi.a"])
            ]
        ),
        .executableTarget(
            name: "AmonhenGpg",
            dependencies: ["AmonhenGpgKit", .product(name: "Sparkle", package: "Sparkle")],
            swiftSettings: [.defaultIsolation(MainActor.self)],
            // .app の Contents/Frameworks の Sparkle.framework を見つける。
            linkerSettings: [.unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@executable_path/../Frameworks"])]
        ),
        .testTarget(name: "AmonhenGpgKitTests", dependencies: ["AmonhenGpgKit"]),
    ]
)
