# TASKS.md

## Sol 0.3.39 update enrollment

- Desktop and Android declare the existing signed GitHub channel. Keep the vault local, preserve the original grants and Android signer, and require explicit enrollment. Test with `make check`, `scripts/test-install.sh`, `scripts/test-connect.sh` and `android/test.sh`.
- Release verification still needed. On disposable devices, upgrade from 0.3.17 via the signed channel on desktop and the signed APK on Android. Reconnect in Settings, verify the original vault opens, check autofill, and confirm a different signer cannot replace the package. Check the next signed offer through Sol Mobile with Android confirmation.

## Signing in the browser refused real shops (2026-12-24, released in v0.3.17)

APV, on the laptop in Brave with the signed v0.3.16: signing in to Freeman Market worked, then *Mark sold* and *Take
down* failed with "SolCrypt denied the request" and "Too many requests. Wait a minute and retry." The same worked on the
Pixel. Two causes, both seen again in an installed Brave with the signed v0.3.16:

1. Freeman asks for the public key right before every signature. The extension refused a website's second request within
   2.5 seconds, and more than eight a minute.
2. Slower than that, the listing itself was refused. The desktop only knew notes. Nobody had tried a shop on it.

A website that asked twice at once also got no answer for the second one until its own timeout.

- [x] Requests wait in line, one question each. Limits, what can be remembered and for how long, and what ends it:
  design/DESIGN.md, Several requests in a row. No signature is ever remembered.
- [x] The desktop knows what the phone knows. `testdata/market.json` holds the same 117 cases for Go and Java. No code of
  the Android app changed, only its tests.
- [x] Found on the way: after an update and a restart, Brave went on running the old background with the new pages. The
  packed extension names its worker after the version now.
- [x] In an installed Brave with made-up identities and pretend money (`scripts/browser/`, `browser-signing.yml`): sign in,
  list, practice sale, counter sale, a no, Mark sold, Take down, lock and unlock, taking the permission back, block, many requests
  at once, the same one three times, leaving the page, the update from the signed v0.3.16 and both mixed versions.
- [x] The same with the signed v0.3.17 itself, updated from the signed v0.3.16. `browser-signing.yml` run 51713182325, CI run
  51713182274, Signed Latest run 51713824659. The first release run stopped before publishing: a test had the version in it.
- [ ] APV tries it on the laptop: update, then sign in, Mark sold and Take down on something of their own.
- [ ] APV tries the Pixel once more with 0.3.17. Its code is the same as in 0.3.16.
- [ ] Not tried by anyone: Chrome with Freeman (only the general Chrome tests ran), the standalone extension with a shop, Windows, macOS, and
  an online order with a real buyer on public relays.
- [ ] Shops that ask for something else (a stall and product, kinds 30017 and 30018, for example) are refused with "doesn’t sign
  this kind of request". Add kinds in `Market.java` and `nostr_market.go` together, with cases in `testdata/market.json`.

## Website sign-in (2026-12-24, released in v0.3.16)

For APV: "send an agent to add it to SolCrypt", so that Freeman Market can be used with the Nostr
identity in SolCrypt. How it works and which rules it changes: design/DESIGN.md, Website sign-in. How to use
and check it: android/README.md. It was built on a branch although AGENTS.md says default branch only, because a push to
the default branch releases to everyone. APV said "Release SolCrypt" on December 24 at 5:30 PM.

- [x] Pairing from a `nostrconnect://` link, and listings, counter codes, orders and uploads shown in words.
- [x] Freeman's real page against the real rules: 3 approvals for a counter sale, 9 for an online order.
- [x] On a throwaway Android 15 with Chrome (`website-sign-in.yml`, run 51693302113): sign in, a listing, a request
  while locked, a no, a stranger's order, the refusal of browsers over NIP-55, disconnect, and the trial copy beside it.
  The relay there was our own. Not tried: Freeman's public relays, Vanadium, GrapheneOS, a fingerprint, hours in the background.
- [ ] APV tries it on the Pixel (GrapheneOS, Vanadium): does the link open it, does the notification
  come while Vanadium is in front, is Vanadium signed in on the way back, with one tap and with a fingerprint.
- [ ] Fewer taps, only if APV asks: today everything is asked every time. The mildest step would be to let the
  "Confirm the payment came" and "Mark as sold / one less in stock" that follow a sale go with the approval of
  that sale's code. Not built.
- [ ] Desktop: the bunker link still signs only profiles and notes, for ten minutes, with a password each time.
  `Market.java`'s checks are in Go since v0.3.17, but only the browser extension uses them. On a computer, use the
  extension or show Freeman's QR code to a phone with SolCrypt.


## Security pass (2026-12-23, shipped in v0.3.6)

Written so that anyone can carry on from here. The rules themselves are in design/DESIGN.md
(URL matching, Browser extension, Android), extension/README.md and android/README.md.

- [x] Site matching uses the whole Public Suffix List, in Go, the extension and Android. To
  update it, download the list and run `go run ./cmd/suffixes list.dat YYYY-MM-DD`.
- [x] Actions: a dry run describes the call and never holds a secret; a save from a plain http
  page leaves https logins alone; repeated ids in an import are handled.
- [x] Extension: a confirmation for a plain http page is given in the popup only; sandboxed
  frames are not filled; clicks on something the page hid or covered don't count; a submitted
  login waiting for an answer is dropped after five minutes.
- [x] Android: browsers are recognised by their certificate (`core/BrowserCerts.java`), http pages
  ask first, keyboards are asked not to learn what is typed.
- [x] Web UI: a lock clears the sidebar, and a late generator or export answer is dropped.
- [ ] Load the packed extension in a real Chrome and Firefox and fill, save and generate once.
  So far its parts ran in headless Chromium: `extension/test/background.test.js` runs the
  background against a made-up browser and vault.
- [ ] Try autofill on a phone in Chrome, Vanadium and Firefox. Browsers without a pinned
  certificate now offer only "Search SolCrypt". To add one, put its package and the SHA-256 of its
  signing certificate, checked against a second source, in `BrowserCerts.java` and the manifest.
- [ ] Refresh the suffix list before each release.

Checks: `make check`, `make browser-test`, `android/test.sh`, `sh scripts/test-install.sh`.

## First install from a Linux shell

- [x] Verify the official stable Sol app record against the Home publisher pin with OpenSSL ML-DSA-87 and accept only the matching Linux bundle and manifest. Skip an existing installation.
- [x] Run `sh scripts/test-install.sh` with Sol on PATH and network access. Disposable Linux amd64 daemon tested against v0.3.4 with corrupted signature and archive, first install, restart, rerun and retained state and browser helper fixtures.
- [ ] Verify on native Linux arm64 hardware.

## Beta release integration

Pin Sol beta 9 source a2e4901d. Validate with GOWORK=off against the published bundled app inputs. Physical upgrade, phone handoff and device-only checks remain open. Preserve previous installers and data.

Open work for this repo. Canonical with AGENTS.md: read both first. Work on the default branch,
keep this list current in the same commit as the work, and delete a task when it is done.
Report on finishing: final SHA, checks run with counts, remaining risks, manual phone steps,
and anything Sol (Codex) must pin or provide.

## Android Autofill on GrapheneOS

APV selected SolCrypt as the default Autofill service on a Pixel 9a running
GrapheneOS. Manual copy/paste works. No matching login, Search SolCrypt or
Unlock SolCrypt appeared on any tested sign-in, including native LinkedIn.
The installed APK version was not reported.

The shared Android dropdown used a TwoLineListItem that RemoteViews rejects.
Keep both lines in a supported TextView. All rows use this presentation,
including the picker when there is no package match and the locked prompt.
The service still offers a dropdown only. The LinkedIn domain table ranks
choices in the picker and never authorizes a native app match on its own.

Android 15 emulator framework check on the two APKs returned false for the
old TwoLineListItem and true for the replacement TextView. The software
emulator's system watchdog interrupted startup before a full sign-in could
be tested. The reported device version and request delivery remain unknown.

- [ ] Physical check with an approved build. Record the SolCrypt version,
  GrapheneOS build and keyboard. On a fresh native LinkedIn sign-in focus
  the identifier and password in turn. Expect Unlock SolCrypt while locked
  and Search SolCrypt while unlocked, even without a linked login. Cancel
  and confirm nothing fills. On a disposable account, choose a synthetic
  login with Remember unchecked and verify no link. Repeat with Remember
  checked and verify that only the chosen login joins the app's matches on
  the next sign-in. A search box should have no login suggestions.
- [ ] Repeat on a controlled HTTPS sign-in in a supported browser using
  Android Autofill. Check the focused origin and an unrelated iframe.
  Record only whether rows appeared, never form values or credentials.

## Browser extension onboarding

- [x] Put a version-matched Chromium ZIP in Settings → Browser extension.
  The read-only solcrypt.browser_extension action uses the release packer,
  checks the manifest version and ID, and supplies a SHA-256 for the UI.
- [x] Include solcrypt-native in the Linux SolCrypt app directory. Make
  registration explicit on the browser desktop, scoped to one browser.
  The helper-only source ZIP builds offline with Go 1.27.5. No web action
  installs software or changes a browser profile.
- [x] Disposable Sol a2e4901d and Chromium checks covered the actual Settings
  download against make extension, missing profile and local vault, refusal
  over SSH or SOL_API, repeat registration, existing records, native save,
  lock and refill. Content-script clicks used fixture messaging.
- [ ] On an approved desktop with extension loading allowed, verify Brave
  Load unpacked → Test connection → Save → refill as one installed flow.
  Managed Chromium blocked extension installation here. Sol's separate
  distribution must carry the helper alongside the app if it repacks it.

## Raypass · interaction and lock-state follow-ups

The interaction and lock-state pass is done (83cca8e, 2026-12-13): one item menu for right-click,
long press, row overflow, detail More and Menu key/Shift+F10; single selection with clear focus;
lock or vault switch closes menus, clears selection and drops stale answers. Tests:
ui/test/menu.test.js and ui/test/app.test.js (synthetic items, fake Sol in ui/test/fakesol.js).

Results on 2026-12-13: make check pass; make extension pass; make browser-test in headless
Chromium 158.0.8127.0 (RAYPASS_BROWSER set): PASS 38 extension/test, PASS 43 ui/test, and ui/test
passed again on two more runs.

## Local beta migration

Two real loopback nodes passed scripts/e2e-real-sol.sh (9 checks including
native messaging, lock events, plaintext scan and bidirectional vault edits).
Packaging uses SolCrypt names. Keep the Firefox ID and v1 signed paths intact.


Source checkpoint d9ba32e. SolCrypt CLI, actions, Android package, extension and native
host use the new ID. See README for the staged transition. Explicit grant required.
The disposable LEGACY_PACKAGE round-trip recovered an original record by ID, rejected
second setup, exercised locked reads, and verified rollback including a new write.
Java vectors and debug APK built. Physical recovery, Autofill, new consent and trusted
signer remain gates. Never remove old data. No live installation or release.

## Full SolCrypt migration (supersedes cosmetic-only rebrand)

New installs and public integration use SolCrypt: repository and Go module `apv022/solcrypt`,
CLI, Sol app ID and `solcrypt.*` actions, and new install metadata. Plan a new Android package and
native host registration as separate upgrade surfaces. Retain legacy readers and the old
packages/commands only for a documented transition. Do not deploy or cut over a real vault in
the implementation sweep.

- [x] Source patch applied. make check, build, extension, Brave 38 + 43, Java 62 and debug APK passed. Removed a reference to a non-public biometric constant on SDK 35. **Source first.** Rebase the tested white-key branding and Go module/import rename onto
  the current working branch. Verify desktop, extension and Android builds. This phase does
  not change vault addresses, grants, signatures, permission behavior, or saved key references.
- [x] **One vault through the ID change.** Coordinate the Sol contract before changing the
  manifest: action names must match the app ID, and signed feed addresses and app data are
  bound to it. Use either an explicit old-vault migration with verified encrypted
  recovery or a narrowly scoped compatibility bridge preserving the current authoritative
  records. Never create a blank vault because the new namespace has no records. Keep
  original keyring IDs, item IDs, stamps, tombstones, and encrypted originals recoverable.
  Test dedupe, interrupted migration, two devices, offline old clients, and rollback.
  Prevent old and new clients from writing two independent vaults.
- [x] **Keep v1 readable.** Preserve v1 AAD/HMAC domains, export discriminator and import identifiers.
  Shared Go/Java vectors protect the crypto contract. `TestRestoreLegacyEncryptedExport` opens a
  checked-in synthetic encrypted export generated by unchanged Raypass at `b51db16`, checks both
  original item IDs and fields, and rejects the wrong password. Android’s pure-Java crypto tests
  also decrypt that fixture and check its v1 marker and original IDs. This is not a live-vault migration.
- [ ] **Client upgrade.** A new Android package is a separate install with its own grants,
  storage, Keystore and autofill settings, even with the same signer. Pair/regrant and prove
  existing vault unlock, item counts, autofill, biometric re-enrollment and rollback before
  removing the old APK. For extension/native host, keep extension IDs for in-place updates
  or document reinstallation; overlap native host registrations with unchanged allowed origins
  and allowed actions, then test Chromium and Firefox fill/save in both version orders.
- [ ] Test old and new action callers against the same synthetic vault: status, add/get, lock,
  denied scope, secret redaction, approval, no duplicate writes, and recovery. Update all
  actual consumers, docs and commands only after the compatibility path is agreed.

## Encrypted import deduplication

Import and orphan recovery now compare the complete portable item contents, not just
the login fields. The synthetic encrypted-backup test preserves separate second-factor
settings, checks that a wrong password leaves the feed unchanged, and verifies retries
do not add duplicates. The Go race suite and Linux/Windows/macOS vet passed. This does
not verify physical Android migration or Autofill.

## Proton Pass ZIP validation

Reject archives with more than one canonical data.json entry rather than
silently importing the last copy. Synthetic ZIP regression covers ambiguity.

## Legacy backup through fill

TestLegacyBackupToFill imports testdata/raypass-totp-v1.json from the b51db16
Raypass exporter. Both logins use the same seed with different algorithms,
digits and periods. The test checks failed imports and retries against feed
counts, reopens locked, restores into a fresh vault and checks selected codes,
peer denial, URL rejection and explicit HTTP confirmation. The Java suite
reads testdata/restored-feeds.json, a snapshot of the encrypted keys and vault
feeds from the restored stage, and checks lock, unlock and picker ranking.

Disposable Sol a2e4901d CLI and native host checks passed for both imports.
The two-device loopback suite passed all nine checks. Chromium policy blocked
loading the unpacked extension, so replay Cancel and Fill anyway in an approved
browser profile. Physical Android upgrade, grants, biometric enrollment and
Autofill selection remain open. Keep the old install and vault intact.

## Physical vault recovery smoke

APV confirmed vault recovery on Dec 13. The report does not specify the recovery method;
do not treat this as an in-place Android APK upgrade or Raygent key round-trip pass.

## Beta 8 pass 1 (2026-12-13): lock, stale answers, Raygent round-trip

Bug found and fixed: a vault action (get, list, export, ...) took the unlocked state, released
the lock, then built its answer; a lock in between still returned the decrypted answer (200).
Root fix in actions.go `vh`: the answer is dropped with 403 "locked" unless the same unlocked
session (lockEpoch, bumped only by a real lock) is still current. Regression test:
TestStaleAnswerDroppedAfterLock (raypass_test.go; get/list/export, lock only and lock+unlock,
then unlock and get works). The test fails without the fix (checked) and passes with it.

Raygent round-trip, proved on a real disposable Sol node (Sol at 1cd6c58 built to a scratch dir,
own HOME, ports and files dir, nothing near port 7777), synthetic vault, value sk-synthetic-test:
raypass.add the way SaveKeyInRaypass does, list {query}+get the way RaypassKey does returns the
same .pass; locked: list fails with "sol: forbidden: locked" and returns nothing (Raygent's
raypassHint matches "locked"); get fails too; after unlock it works again. No shape difference:
list rows carry id and name, get carries pass. Re-run:
`SOL_BIN=/path/to/sol make raygent-roundtrip` (or `scripts/raygent-roundtrip.sh /path/to/sol`).
Build sol: `cd ~/Sol && go build -o /path/to/sol ./cmd/sol`.

Untested: the same through Raygent's own code (only its exact calls were replayed), the Android
phone path (UseSol link), and a lock racing a write action (add/update return locked even if
the write landed; the client should re-list).

Left:
- Try long press on a real phone screen once (the tests only fake the touch events).
- Decide whether ui/test should stay in the binary: `//go:embed ui` also serves it (true before
  this pass), so the synthetic fixture ships with the app.

## v0.3.0 candidate on 8c2e3b5

The new key mark covers the app, launcher and extension. No vault format or identity change. Local make check passed. Chromium passed 38 extension and 43 UI cases. All 62 Java cases and the disposable Raygent synthetic vault save, read, lock and unlock test passed. Android 14 emulator upgraded from beta 5 and opened with the same application ID and signing certificate. Existing physical vault migration, recovery and Android autofill remain unverified. Do not reset an existing vault.

v0.3.0 ddbfcd5 published as Latest. All 15 assets downloaded and verified against the signed release.

## Signed Latest

The read-only workflow_dispatch preflight verifies the published channel and
runs source checks. Only a qualifying default-branch push can publish.
Local make check and signed v0.3.0 asset verification passed. The GitHub
preflight passed on the Sol 1513fe7 pin. Only publishing targets the release
environment. Verified its default-branch-only policy and no required
reviewer per APV. Both jobs use the Android SDK's explicit sdkmanager
path. Verified these environment secrets by name only: ANDROID_STORE_B64, ANDROID_STORE_PASS,
ANDROID_STORE_ALIAS and CHANNEL_KEY_B64. Preserve existing identities.
Confirm the Android upgrade on a physical device. No release cut here.
CI uses the same hosted Android SDK and D8 as Signed Latest after Maven Central returned HTTP 429 downloading the fallback Android jar.

## Nostr signing review branch

- [x] Local owner-only desktop and Android identities, isolated encrypted records, dedicated
  backups, one-shot note approval and durable per-client blocks. See design/DESIGN.md.
- [x] Synthetic Go, JVM and Chromium fixtures, including BIP340, NIP-44, Android/Go
  storage vectors, lock/deny/replay, two-device block and a loopback WebSocket bunker.
- [ ] Review the pinned dependencies, release supply chain, crypto API
  use and confirmation UX. Review Sol caller identity through an installed local host.
  Allow kind 0 profiles and kind 1 notes, with the Android exception below. Keep the approval surface narrow.
- [ ] Load packaged extension with disposable Brave and Firefox profiles and the actual
  host. Verify nav, iframe, lock and block during approval, autofill and account switching.
- [ ] Test fresh Amethyst and a second signed client in an emulator and on GrapheneOS.
  Verify the no-provider fallback, substituted package certificate, lock race, document
  picker backup/restore both ways, API 26 and current Android signing and autofill regression.
- [ ] Test independent NIP-46 clients, relay disconnect and revoke during network writes.
  Use disposable identities only.

### Nostr review follow-up

- [x] Hold the local block from the start of revocation until the feed confirms it.
  Keep refusing during this unlock if persistence fails, report failure and allow retry.
  Reject stale-session revocation. Count Unicode code points in both backup passphrase checks.
- [x] Real daemon and two disposable homes passed all ten checks in PR #3 CI (51436410879).

The CI daemon step builds Sol from the go.mod pin, starts two disposable homes and
exercises native Nostr public key, signing, in-flight cancellation and subsequent block.
The test uses no release credentials. Keep installed browser/device checks separate.


### Android packaging follow-up

PR #3 merged at 10f6294. Signed Latest 51437164333 stopped because the APK included JNI.
Replace ACINQ with pinned pure Java Bouncy Castle 1.87 and enforce the same native-code
check during APK builds. Preserve NIP-55, the envelope and the Sol release policy.
See design/DESIGN.md for source and vector provenance. Check Amethyst on hardware
with a disposable identity before relying on device interoperability.

### Brave updates (0.3.8)

- Linux desktop setup and rollback use the installed app binary, independently of
  vault actions and solcrypt-native. See README and design/DESIGN.md.
- Run the installed-extension CI smoke on disposable profiles. Repeat the manual
  Arch/Brave steps in extension/README.md before claiming device compatibility.
- Retain the CRX public identity. No store, self-hosted CRX or Firefox signing change.
- Installed Chrome test uses DOM locators under the existing MV3 content security policy.
- Compare browser and direct updater status on a failed synthetic check without logging receipt data.
- Chromium native messaging requires an object envelope. Keep a single strict field and ordered four-string payload.
- Exercise browser Load unpacked through the visible developer controls in the disposable profile. Check activation after runtime.reload.
- Xvfb uses a disposable Openbox session so the GTK picker receives the selected managed path.
- Start the CI picker on Home and show hidden directories before selecting the managed folder.
- In Home use Ctrl+H to show the managed directory in the Linux picker.

### NIP-55 discovery and creation

Amethyst queries BROWSABLE but sends a for-result VIEW without the category.
Reject actual web launches. Test with the pinned Amethyst APK and a separate
client on the disposable Android runner. Repeat on GrapheneOS in one profile.
New Nostr identity routes to the existing signer flow on both platforms.
Existing backup pickers remain user-directed. No stored passphrase or folder access.
- Isolate emulator resources on a fresh runner and capture boot failures before the device test.
- Use an explicit temporary AVD home independent of the runner SDK defaults.
- Review each kind 0 public replacement, including omitted-field warning and exact tags.
  Allow name, display_name, about, pronouns, HTTPS picture/banner/website and nip05.
  Reject payment fields, identity claims, AUTH, relay lists and other event kinds.
  Check profile publication separately on a private relay. No live-site changes.
- Match the New button exactly in the emulator. Amethyst sends separate external identity claims (10011) after profile metadata. Decline populated claims and standalone requests.
- Exercise the installed offline Amethyst profile editor with a disposable npub deep link and verify local readback.
- Bound profile URL hosts before matching and reject invalid host labels. No URL is fetched.
- Amethyst 1.22.2 requests a separate empty external identity list before it sends metadata. Test a separate consent prompt limited to the same app, key and session immediately after a profile approval.
- Wait for the telephony service before disabling networks and use a smaller emulator display.
- Reject relay authentication even during profile save. Permit only the literal Amethyst client label on an otherwise empty 10011. Enforce IPv4 and IPv6 isolation for the disposable Amethyst UID before launch.

### Linux Settings extension setup

- Prepare only the signed embedded extension and register the fixed helpers from
  the unlocked local Settings page. Require cookie-free local bootstrap,
  one-use ticket, reauthentication and separate desktop consent.
- Test disposable Brave first install, same-ID adoption and update through
  Settings alongside the Chromium Options suite. Verify native connection,
  saved storage, denied operations, replay, lock and origin restrictions.
- Keep the manual fallback. No remote installs, profile scanning or policy changes.
- Include valid desktop action fields in the all-actions peer denial regression.
- Exercise the shared visible GTK folder picker in Brave as well as Chrome for Testing.
- Brave first install and native connection passed. Preserve the Developer mode switch between user-selected folders during adoption.
- Show Nostr signer records in All and Identities on desktop and Android, including
  pre-existing and synced identities. Keep npub and hex copy plus per-key encrypted
  backup. Never treat signer records as ordinary items or offer raw nsec export.
  Cover unlock, search, lock, desktop backup and Android picker in disposable tests.

### App-only Linux channel and Android approval follow-up

The signed 0.3.10 channel contains the app, manifest and icon only. The standalone
native host in the full archive is outside the app folder. Test this exact layout
on both disposable daemons. Share the existing allowlisted host implementation
with the installed signed app, retaining separate entry paths for vault and updater.
- Exercise real Android enrollment on the disposable emulator using only a test PIN and virtual sensor.
- Require fresh, vault-specific Keystore approval after explicit review. Exercise native prompt cancellation, large text, raw preview, matching key and consecutive Amethyst events.
- Keep the signer and enrollment paths compatible with both D8 and the lambda-free toolchain.
- Check dialog availability before reauthentication and report fixed setup stages. Accept bounded lud16 public profile metadata only, without resolution or payments.
- Test timeout, new fingerprint invalidation, password fallback and locked refusal with the external Android client.
- Review narrow Amethyst Blossom upload and media tokens. Deny missing hash, size or expiry and warn about unscoped use.
- Bind NIP-07 popup review to one browser tab and one validated server ticket. Cover actual installed Chromium and Brave, close, denial, signature, replay and revoke.
- Exercise real Amethyst photo picker with the public app icon and network isolation. Extend browser mocks with native window lifecycle events.
- Block untrusted overlays on supported Android windows and document the popup and file-specific authorization boundaries.
- Keep the real Amethyst release offline. Confirm network failure, use a reserved avatar URL and check its exact profile review.
- Validate denial payloads at the external client callback even if another activity takes foreground after system authentication.

### Brave sign-in follow-up
- Exercise Primal web login in the disposable Brave session with only static resources available.
- Probe provider availability from the toolbar and keep fixed request outcomes in the extension session only. Check local-only locked and missing identity outcomes.
- Run the signed 0.3.11 app against a managed upgrade after legacy unpacked adoption. Test prompt expiry and locked denial.
- Bind the popup to a live isolated bridge in the actual browser document. Preserve same-document history routing, reject replaced documents.
- Test both automatic sign-in and the guest Get Started → Advanced login options path. A reload at the same address must cancel.
- Exercise Brave loading-only history notifications and a delayed first-visit decision during the /home transition.
- Verified both production Primal login paths with only HTTPS static assets in Brave job 159109232014. Keep external pages out of routine CI. Preserve the public-key result across immediate rate-limited signing attempts.

### Signer permissions
- Separate password fallback from enabled biometric approvals. Correlate even locked rejections by valid request ID. Exercise installed Amethyst and the fixture without password controls.
- Compare Amber db6bce79 intent permission lookup and expiry. Keep client and key scopes exact. Never bypass fresh authentication, preapprove a permissions extra, or change vault format.
- Exercise temporary operation denials and preferred identities on both platforms. Check kind 7, 1111 and 30023 validation without extending NIP-46. Retain explicit authentication for each decision.
- Verify physical GrapheneOS fingerprint enrollment and real relay publication separately. No public uploads, payment authority, background approvals or message decryption in this pass.
- Check the installed Amethyst share composer with firewall active. Repeat static production Primal login with scoped controls in the disposable Brave runner.
- Report strong biometric status and preserve enrollment on transient Keystore errors. Both production Primal paths passed again in job 159121917979. Leave production assets outside routine CI.
- Diagnose missing bridge separately from missing host access. Verify the exact active origin in the real Brave toolbar popup.
- Test preserved standalone 0.3.6 registration with a parallel signed app alias. Add owner-only script-free local review for Linux desktops with xdg-open and no dialog utility.
- Opt in to signed managed-folder refresh at startup. Test rollback, tamper and disable, activate from Options and exercise private approval in installed Brave.
- Exercise the digest-pinned signed 0.3.12 app before migration. Published 0.3.6 standalone host reports dev and rejects nostr_request while ping succeeds. Report on-disk enrollment separately from active browser state.
- Report Nostr popup capability separately from native connectivity. Exercise activation without waiting for navigation in a closing Options tab and inspect the actual toolbar via the extension popup view.
- Revalidate static UI modules after desktop upgrades. Check that Settings exposes the actual opt-in on migration from signed 0.3.12, including one hard reload if the old UI remains visible.
- Handle confirmed Options target destruction during reload only. Verify Nostr capability and exact version through a new Options document after the side-by-side switch.

- Add foreground follow lists, nonempty public relay lists and authenticated text-note reposts. Bind remembered choices to a single identity for the verified caller and operation. Exercise Brave popup approvals, Android biometric review and offline Amethyst follow with disposable accounts. Keep direct messages, generic reposts and silent allows out of scope until a separate safe design is reviewed.
- Put signed Linux extension setup and activation first. Keep automatic refresh opt-in, distinguish update registration failures, move developer downloads under advanced help and check button visibility and hit testing in a narrow installed Brave window.
- Correct stale Settings counts after unlocking directly into Settings. A disposable browser test reproduced four ordinary items in All with zero in Settings. Refresh only the two count labels, preserve forms and show a placeholder pending the first load. No vault or sync change.
- Separate local web Settings and extension-only controls. Provide the fixed developer-ID Options address, show which helper answers, and return to the Options verification screen after an explicit helper switch. Do not infer approval or make web pages able to switch helpers.
- Compare delayed client login with a disposable isolated reference extension and production static resources only. Keep earlier release layout checks separate from new controls.
- Exercise explicit short-lived login retries on a single document and independently check disposable Amethyst uploads on loopback.
- Distinguish automatic signer failure from user denial. Exercise NIP-10 replies, installed browser retry limits and post-login loopback media preferences.
- Test profile and client tags from Primal, reopened managed Brave, and a disposable local relay with verified avatar readback via an HTTPS fixture alias.
- Support one explicit unlocked approval per ordinary request in Android and verified Linux managed extensions. Preserve biometric opt-in and password mode, verify per-ticket proof, lock/revoke/expiry and fresh user consent.
- Verify local bundle integrity, separate destructive confirmation and test popup denial on target close.
- Test Primal through the visible composer and repeat login with Approve once.
- Exercise isolated Primal relay hints and cancellation and bound Quartz expiry across a clock tick.
- Acknowledge Primal cache protocol negotiation before relay hint lookup.
- Use function predicates for Primal response checks under strict content security policy.
- Record installed client acceptance and keep the network comparison opt-in with offline lock-race coverage.
