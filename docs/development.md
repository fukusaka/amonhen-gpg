# Development

[日本語](ja/development.md)

Building, testing, and checking the screens. For the design see [architecture.md](architecture.md) and
[ui.md](ui.md).

Tests and screenshots never touch `~/.gnupg`: they use temporary keyrings. Never point the app or the tests at your
own keyring.

## Build and test

```sh
cargo test --workspace                      # Rust; integration tests run gpg in a temporary --homedir
cargo clippy --workspace --all-targets -- -D warnings
scripts/build-core.sh && (cd apps/macos && swift test)
scripts/build-app.sh snapshot               # dist/Amonhen GPG Snapshot.app and its zip
```

After changing a workflow in `.github/workflows`, check it with
[actionlint](https://github.com/rhysd/actionlint) and [zizmor](https://docs.zizmor.sh)
(`brew install actionlint zizmor`):

```sh
actionlint && zizmor --persona=pedantic .
```

- `scripts/build-core.sh` builds the Rust core as a static library and generates the Swift bindings (not committed).
- `scripts/swift-build.sh` runs `swift build` in `apps/macos` so that the app records the real SDK version (Swift 6.4
  otherwise records the deployment target, and macOS shows the app with the old look).
- `scripts/build-app.sh [stable|snapshot]` signs with `AMONHEN_SIGN_IDENTITY` if set (ad hoc otherwise), and notarizes
  when the App Store Connect API keys are given (`scripts/notarize.sh`). It puts Sparkle.framework in the app for
  updates, and with `AMONHEN_SPARKLE_KEY` it also writes `dist/appcast.xml` (`scripts/appcast.sh`).
- The integration tests skip when `gpg` is missing. A test against a keyserver runs only with
  `AMONHEN_TEST_KEYSERVER=hkp://127.0.0.1:11371` and a local keyserver from `scripts/test-keyserver.sh up` (Podman).

## Checking the screens

```sh
scripts/snapshots.sh [dist/snapshots] [light|dark]
```

It builds the debug app, makes a sample keyring (`scripts/sample-keyring.sh`), captures the three places and every
sheet, and stops the keyring's gpg-agent afterwards. It opens the real window and captures it with `screencapture`,
so the app that runs the script needs Screen Recording permission the first time.

One screen at a time:

```sh
"$(scripts/swift-build.sh --show-bin-path)/AmonhenGpg" --homedir "$(scripts/sample-keyring.sh)" --snapshot out.png --place mine
```

Launch options: `--homedir <dir>`, `--gpg <path>` (comes before the gpg chosen in Settings), `--keyserver <url>`, `--snapshot <file.png>` (capture the window
and exit), `--place mine|others|staging`, `--sheet extend|create|revoke|certify|details|detailnames|detailkeys|detailsignatures|otherdetails|delete|userids`,
`--stage <file>` (put a key file into Keys to Accept first), `--appearance light|dark`, `--search <text>` (fill the search
field). `--place`, `--search`, `--stage` and `--appearance` also work without `--snapshot`, to open a window that is driven and
captured by other means (`screencapture` needs Screen Recording, which a session over ssh does not have).

## Icon and banner

Both are drawn in code. Edit the script and run it again:

```sh
swift scripts/make-icon.swift      # apps/macos/Icons (and AppIcon-sizes.png to check 16, 32 and 64 px)
swift scripts/make-banner.swift    # docs/images/banner.png
```

## Landing page

The landing page (https://fukusaka.github.io/amonhen-gpg/) is plain HTML in `site/`: `index.html` in English and
`ja/index.html` in Japanese; change both. `{{VERSION}}` stands for the latest stable release. To look at it locally:

```sh
scripts/build-site.sh /tmp/site 0.6.2    # without a version, asks GitHub for the latest release (gh)
python3 -m http.server -d /tmp/site
```

`.github/workflows/pages.yml` builds and publishes it to GitHub Pages when `site/`, the images or the icon change on
`main`, and after each release (`release.yml` runs it last), so the download links follow the latest version.

## Releases

CI (`.github/workflows/ci.yml`) runs the tests on every push to `main` and on pull requests, except pull requests that
only change Markdown files, `docs/` or `site/`. The tests run once per tree: when a pull request's tests pass, CI keeps a
`tested-<tree>` artifact, and a push to `main` with the same tree (or one that only changes documents since a tested
parent) skips them (`scripts/ci-tested-tree.sh`). On `main`, a commit that `main` has already moved past leaves the macOS
tests and the snapshot to the newer commit's CI (`scripts/ci-main-moved.sh`); its run still passes. CodeQL scans `main` after each push (Rust and Actions) and everything weekly,
Swift included; it does not run on pull requests. On `main`, when they pass, it builds a signed and notarized snapshot
and replaces the `snapshot` pre-release. On the commit that raises the version in `Cargo.toml`, CI compiles the stable app instead of a
snapshot and keeps it for 30 days (`stable-compiled`, `scripts/ci-release-commit.sh`), without the signing keys. A
`v<version>` tag that matches `Cargo.toml` and has passed CI waits for approval, then packages that compiled app (or
compiles it again if there is none), signs and notarizes it, and makes the Release (`release.yml`). The signing and
notarization secrets live in the `release` environment; the `publish` environment holds no secrets and requires a
reviewer, so nothing is signed or released until someone approves it. `scripts/build-app.sh` runs both halves,
`scripts/compile-app.sh` and `scripts/package-app.sh`.

The app updates itself with [Sparkle](https://sparkle-project.org) (`apps/macos/Sources/AmonhenGpg/Updates.swift`).
Each Release carries an `appcast.xml` next to the zip, listing only that version: the stable app reads the one on the
latest Release, and the snapshot app the one on the `snapshot` pre-release (`SUFeedURL`, written by
`scripts/package-app.sh`). `scripts/appcast.sh` signs both the zip and the appcast with the EdDSA key in the `release`
environment's `AMONHEN_SPARKLE_KEY` secret, and the app rejects anything not signed with the public key in its
`Info.plist` (`SUPublicEDKey`, `SURequireSignedFeed`). The packaging stops without that secret. The private key is in
the maintainer's login keychain (Sparkle's `generate_keys`); losing it means users must update by hand once to a build
with a new public key.

User-visible changes go under `Unreleased` in `CHANGELOG.md` (English only), grouped per release rather than per
commit. To release:

1. In `CHANGELOG.md`, change `## Unreleased` to `## [x.y.z] - YYYY-MM-DD` and make sure a short summary paragraph
   follows it: it becomes the Release notes (`scripts/changelog-notes.sh x.y.z`), and the release stops without it.
2. Set `version` in `Cargo.toml` to `x.y.z`, merge to `main` and wait for CI.
3. Optionally, check signing and notarization first: run the Build workflow by hand on `main`
   (`gh workflow run build.yml --ref main`). It builds, signs and notarizes the stable app like a release and keeps the
   zip as an artifact for a week, without making a Release.
4. Tag that commit `vx.y.z` and push the tag.
5. When the Release workflow stops at "Approve the release", approve the deployment (Review deployments on the run's
   page). It then signs, notarizes and publishes. Rejecting it signs nothing and leaves no Release; to try again later,
   re-run the failed jobs of the same run.
