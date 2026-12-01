# Changelog

User-visible changes, by release (`v*` tags). Changes not released yet go under `Unreleased`; on release, that
heading becomes `## [x.y.z] - YYYY-MM-DD`, followed by a short summary paragraph that becomes the GitHub Release
notes.

## Unreleased

## [0.7.0] - 2026-12-02

The app now updates itself: it checks GitHub once a day, if you agree, and installs a new version only when you say
so. Versions up to 0.6.2 need one last update by hand.

### Added

- The app updates itself. On the second launch it asks whether to check for updates automatically (once a day);
  Check for Updates… in the app menu and Updates in Settings do it by hand. The stable app follows releases and the
  snapshot app follows snapshots. Updates are signed, and the app installs only those signed with its key.

## [0.6.2] - 2026-12-01

Snapshots are notarized like releases, so a snapshot downloaded in a browser opens without a security warning.

### Changed

- Snapshots are notarized too, so they open without a security warning even when downloaded in a browser.

## [0.6.1] - 2026-11-27

Files carried between your Macs are easier to tell apart: signing requests and local signatures are named after
the Mac that saves them and the date.

### Changed

- Signing requests and exported local signatures are named after the Mac that saves them and the date, such as
  `Signing request from <Mac name> 2026-11-27.asc`, instead of the same name every time.

## [0.6.0] - 2026-11-26

Local signatures now reach a Mac without your primary key: carry them over from the Mac with it, ask that Mac to
sign keys for you, or create a key on this Mac that signs others' keys for this Mac only.

### Added

- Others' Keys has a Local Signatures menu in the toolbar to carry local signatures from the Mac with your primary key to a Mac without it. Export Local Signatures… saves the keys you signed locally with those signatures; Import Local Signatures… adds them on the other Mac to keys already in its keyring, and says which keys to accept first.
- The Local Signatures menu can ask the Mac with your primary key for those signatures. Ask Another Mac to Sign… saves the keys you choose as a request signed with your key; Open Signing Request… on the other Mac opens only requests from your own key, signs the chosen keys locally and saves their signatures to bring back.
- On a Mac without your primary key, Create a Key for This Mac… (in the Local Signatures menu, and in Sign Key… when no key can sign) makes a key that only signs others' keys locally, so they become valid on that Mac. It has no email address and is never published; My Keys marks it, offers only Details, Change Passphrase and Delete for it, and does not ask to back it up. Sign Key… without a key that can sign also offers to save a signing request for that key.

## [0.5.1] - 2026-11-25

SSH Signers lists its lists in the sidebar, under SSH Signers, and shows people in a table: open a person to see
their keys, and use a row's menu for its actions.

### Changed

- SSH Signers no longer splits people and lists with a switch at the top. The lists sit under SSH Signers in the sidebar: SSH Signers shows everyone, and a list shows its file, Set Up git… and Remove List… above the people. People are an outline table with their account, lists and a short status; opening a person shows their keys, and the actions are in each row's context menu.

### Fixed

- After importing an allowed signers file, the notice no longer says that 0 lines could not be imported.

## [0.5.0] - 2026-11-25

The Web of Trust in Others' Keys is easier to read and to undo. Owner trust has its own column, validity uses
gpg's terms, Verify is now Sign Key, and you can withdraw your signatures on a key. The key window lists every form
of a key ID, and SSH Signers shows people and lists apart and explains how to set up git.

### Added

- The key window shows the key ID in gpg's long form, without spaces. The button next to it lists every form (long, 0xlong, short, 0xshort, and the fingerprint with and without spaces); clicking one copies it. The Keys tab shows the key ID of each subkey too.
- Withdraw Your Signatures… in the row menu of Others' Keys removes the signatures you made on a key: local ones are deleted, published ones are revoked (send the key again to tell others).

### Changed

- SSH Signers shows people or lists, chosen with a switch at the top, instead of both one under the other. "Use with git" is now "Set Up git…", a sheet that explains gpg.ssh.allowedSignersFile and shows the git config commands; clicking one copies it.
- Others' Keys shows owner trust in its own column, and validity in gpg's terms (Full, Marginal, Unknown, Not valid) instead of verified and not verified.
- "Verify…" is now "Sign Key…", which says that it signs the key with your own key (Web of Trust). The button in each row of Others' Keys is gone; Sign Key… is in the row menu and the key window, and says so and is disabled when your primary key's secret is not on this Mac.

### Fixed

- The key ID of a v5 key (such as gpg's post-quantum keys) was taken from the wrong end of the fingerprint. The table, the key window and the names of exported files now use the key ID gpg gives.

## [0.4.4] - 2026-11-24

SSH Signers works with a key whose primary key's secret is kept elsewhere: the record of signers is signed with
the signing subkey on this Mac.

### Fixed

- SSH Signers works with a key whose primary key's secret is kept elsewhere and only a signing subkey is on this Mac: the record of signers is signed with that subkey. Before, SSH Signers said no key of yours could sign, and accepting SSH keys from Keys to Accept failed without a message; it now says so when no key can sign.

## [0.4.3] - 2026-11-24

Choose the keyserver and how names are looked up in Settings. If searching Keys to Accept by fingerprint fails
with "Invalid argument", for example with a VPN, choose macOS for name lookup. The help diagram in SSH Signers now
stays inside the window.

### Added

- Settings chooses the keyserver (keys.openpgp.org, keyserver.ubuntu.com or another URL), used to search Keys to Accept by fingerprint and to send your public keys, and how Keys to Accept looks up names: GnuPG's built-in lookup (the default) or macOS. Choose macOS when searching by fingerprint or Fetch Again fails with "keyserver receive failed: Invalid argument", for example with a VPN or per-domain DNS.

### Fixed

- The diagram from the ? button in SSH Signers no longer reaches past the window's right edge: it now opens in a sheet over the window, with smaller boxes when the window is narrow.

## [0.4.2] - 2026-11-23

Small fixes to Keys to Accept and SSH Signers. Fetch Again fills the search field with what it looked up, and the
diagram of how keys flow also opens from a ? button when the place is not empty.

### Changed

- Fetch Again fills the Keys to Accept search field with what it looked up first: the email address for a key from WKD, the account for a key from GitHub or GitLab, otherwise the fingerprint.
- The diagram of where keys come from and where they go now also opens from a ? button in the toolbar of Keys to Accept and SSH Signers when they are not empty.

## [0.4.1] - 2026-11-22

Fetch SSH signing keys with an account and fetch others' keys again. Searching Keys to Accept for a GitHub or GitLab
user also brings the account's SSH signing keys, with guesses for the email address git shows as the signer. Fetch
Again gets a new expiry or a revocation for others' keys, and Keys to Accept lets you choose what to search by.

### Added

- Searching Keys to Accept for a GitHub or GitLab user also fetches the account's SSH signing keys. Choose the email address git shows as the signer from guesses about the account (addresses GitHub verified, the addresses in its OpenPGP keys, the public profile, the no-reply address) or type another, then accept them into SSH Signers; the account is linked to the person for Check for Changes.
- Fetch Again on others' keys (in the row menu and the key window) fetches the key again from where it came from (WKD or a GitHub or GitLab account) or from the keyserver, to get a new expiry or a revocation. The copy waits in Keys to Accept, marked In your keyring with the expiry of your copy, and Update merges it into your keyring.

### Changed

- Keys to Accept is now last in the sidebar, after SSH Signers.
- Keys to Accept has a pop-up menu to choose what to search by: email address, fingerprint, GitHub or GitLab. For GitHub and GitLab, the user name is enough. Pasting an email address, a fingerprint, `github:name` or a profile URL still works and picks the kind.
- When empty, Keys to Accept and SSH Signers show a diagram of where keys come from and where they go. The empty Keys to Accept is centered instead of sitting at the top left.

## [0.4.0] - 2026-11-22

SSH signers for git. Keep the SSH keys others sign commits with as git's allowed signers: fetch them from a GitHub or
GitLab account, or import an existing allowed signers file, accept each one in Keys to Accept (formerly Staging), and
write a file per list for `gpg.ssh.allowedSignersFile`. Imported SSH keys can also be backed up.

### Added

- Back up imported SSH keys from their menu (Back Up…). The backup keeps the passphrase protection gpg-agent gave the key, so no passphrase is asked; keys gpg-agent holds without a passphrase are not backed up. Restore it with Add SSH Key… (needs GnuPG 2.5.14 or later).
- SSH Signers, a new place that keeps git's allowed signers for commits others sign with SSH keys. Add people with their GitHub or GitLab account; their SSH signing keys are fetched with curl and wait in Keys to Accept until you accept each one, as taken from the account or after comparing the fingerprint. Check for Changes fetches them again; retire keys that are gone or no longer trusted, so older commits stay verified. People go into lists, each written as its own allowed signers file to point `gpg.ssh.allowedSignersFile` at; the app never changes git's settings. The record is signed with your own key, and changes made outside the app are reported.
- Import an existing allowed signers file into SSH Signers (Import Allowed Signers File…). Its lines wait in Keys to Accept to be accepted one by one or all at once into a list, keeping `valid-after` and `valid-before`; lines that cannot be imported are listed with the reason. Check for Changes then compares the imported keys with the person's GitHub or GitLab account.

### Changed

- Staging is now called Keys to Accept, which says what it is for: fetched keys wait there until you check and accept them.

## [0.3.0] - 2026-11-18

The web of trust. Set how far you trust the owners of others' keys, and keys they signed count as verified; the key
window shows whose signatures made a key verified. A key whose secret key is on another computer can be marked as
your own. Needs GnuPG 2.4.6 or later.

### Added

- Key details show whose signatures made another person's key verified (your own keys, and keys whose owner you trust), and, for your own keys, how many keys signed them.
- "Mark as My Key…" for a key in Others' Keys that is your own, with its secret key on another computer; it moves to My Keys. "Not My Key…" moves it back.
- Owner trust for others' keys: choose how far you rely on a key's owner to check other keys (not set, not at all, marginally, fully) from the row menu or the key details. Keys signed by people you trust then count as verified.

### Changed

- Requires GnuPG 2.4.6 or later (was 2.4.1), the first version that can set owner trust without the interactive editor. With an older gpg, the app warns above the lists.

## [0.2.0] - 2026-11-17

Finding and comparing keys, and more of SSH. Search your keys, see others' keys in a sortable table, and open any key
in its own window with its signatures, origin and revocation reasons. Staging fetches keys from GitHub and GitLab.
Your own keys can now be turned on for SSH, get a subkey for SSH, and imported SSH keys can be copied and removed.
Settings let you choose the gpg to use, and warnings are quieter.

### Added

- Search My Keys and Others' Keys by name, email address or fingerprint.
- Others' Keys is a table: sort by any column, choose and reorder the columns, and filter by verification from the
  toolbar; the sidebar counts the keys. The columns, sort order and filter are remembered.
- Key details open in a window of their own (double-click, Details…, or Key > Show Details ⌘I), so keys can be
  compared side by side. Tabs show an overview (key ID, algorithm and, for your own keys, where the secret key is, its
  backup, its revocation certificate and SSH use), the names and addresses, and each subkey's fingerprint and keygrip.
- A Signatures tab in the key window lists every signature on the key. Signatures from your own keys and from keys
  you verified come first; the rest are dimmed, since they are no proof that the key is genuine.
- The key window shows where a key came from (keyserver, WKD or file) and when it was last refreshed, why a key,
  subkey or name was revoked, and the SSH fingerprint of authentication subkeys. Keys moved out of staging keep their
  origin. Staging shows where each key came from too.
- Staging fetches the keys a GitHub or GitLab user publishes: search for `github:name`, `gitlab:name` or the profile
  URL.
- Press the space bar on others' keys to quick-look the selected key's fingerprint, validity and expiry.
- A warning above the lists when gpg is older than 2.4.1, which the app needs.
- Settings (⌘,) shows the gpg in use and its version, and lets you choose another gpg or go back to finding it
  automatically.
- Turn your own key on or off for SSH from its menu (Use for SSH, Stop Using for SSH).
- Add a subkey for SSH to a key that has none: it expires with the key and is offered to SSH right away.
- Imported SSH keys show their comment, and their menu copies or exports the public key and removes the key from
  gpg-agent.

### Changed

- Warnings on your own keys are quieter: only expiry within 14 days stays orange; a missing backup or revocation
  certificate, expiry further away and SSH support being off are shown in gray.
- My Keys lists usable keys and keys not usable on this Mac by expiry, soonest first, so the key that needs extending
  is at the top.

### Fixed

- Your own keys can be selected in My Keys, so double-clicking one opens its details and Key > Show Details ⌘I
  works for it too.

## [0.1.0] - 2026-11-14

The first release: a GnuPG front end for macOS that keeps your own keys usable and safe. It shows which of your keys
can sign, decrypt and log in over SSH, and where; warns about keys without a backup or a revocation certificate and
about keys about to expire; and checks fingerprints before you trust someone else's key.

### Added

- My Keys groups your keys into usable, not usable on this Mac, and used before, and shows for each whether it can
  sign, decrypt and authenticate, on this Mac or on a smart card.
- Create a key, extend its expiry (with its subkeys), change its passphrase, back up its secret key, and add, make
  primary or revoke its names and email addresses.
- Warnings for keys without a recorded backup or a revocation certificate, and for keys about to expire; a missing
  revocation certificate can be created again.
- Revoke a key and send it to a keyserver or export it so others learn of it. Deleting a secret key asks for a backup
  first and for the last digits of its fingerprint.
- Others' Keys: mark a key as verified after comparing its fingerprint with its owner, see who verified it, and delete
  public keys.
- Staging: find keys by email address (WKD, then keys.openpgp.org) or fingerprint, or open a key file, and look at them
  before importing them into your keyring.
- SSH through gpg-agent: turn SSH support on, use an authentication subkey for SSH, add existing SSH keys, and copy or
  export the public key for `authorized_keys`.
- Passphrases are always asked by pinentry; the app never sees them, and tells you how to set up pinentry-mac when no
  dialog can be shown.
- Requires macOS 14.4 or later on Apple silicon and GnuPG 2.4.1 or later. English and Japanese.
