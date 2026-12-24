# SolCrypt

SolCrypt replaces Raypass. This candidate requires Sol with the explicit
`raypass-v1` grant. Its new `solcrypt.*` actions still operate on the original
signed keys and vault feeds. IDs, clocks, deletions and encrypted backups stay intact.
No feed copying or automatic permission transfer occurs.

Before switching, drain every old device's queued changes, verify the password and
restore an encrypted backup in isolation. Keep old packages, data and signer. Stop
all writers. Remove only the old Sol registration, then install SolCrypt or connect
the fresh app.solcrypt Android package. Approve the existing-vault scope and each
required action explicitly. Unlock and compare known items and trash before writing.
If setup appears unexpectedly, stop and check identity and sync. Roll back by removing
the new registration and reauthorizing the old app against those same feeds.
Keep the original APK installed until recovery is verified. Re-enable Autofill and
biometrics separately. Install the new native host before enabling the upgraded
extension. Browser extension IDs are unchanged. The old host remains available to
the old extension for rollback and cannot invoke the new namespace.

Test both directions with LEGACY_PACKAGE pointing to a disposable legacy app package
and SOL_BIN pointing to the candidate daemon via make raygent-roundtrip.

SolCrypt is a password manager built as a [Sol](https://github.com/apv022/sol) app. It keeps your
logins, secure notes, cards, identities and crypto wallets in a vault that is encrypted on your
own devices and synced between them by Sol. Sol stores and carries only ciphertext. Autofill
comes from a browser extension (Chrome family and Firefox) and an Android app, and every
operation is also a command that you or an agent can run from a terminal.

The contract (crypto format, item model, actions, extension and Android protocol) is
[design/DESIGN.md](design/DESIGN.md). Rules for contributors are in [AGENTS.md](AGENTS.md).

## Features

- **Item types**: logins (username, password, several URLs, TOTP, notes, custom fields,
  password history), secure notes, payment cards, identities, and crypto wallets (seed
  phrase, private key, address, network, BIP39 passphrase, derivation path).
- **One-time codes**: TOTP per RFC 6238 (SHA1, SHA256 and SHA512, 6 to 8 digits, any
  period) from `otpauth://` URIs or bare base32 secrets, plus Steam Guard codes.
- **Generator**: random characters or EFF-wordlist passphrases from `crypto/rand` with no
  modulo bias, with the entropy shown.
- **Organisation**: folders (nested, like `Work/Servers`), favourites, tags, search, and a
  trash with restore and purge.
- **Health report**: weak, reused and old passwords, with a score.
- **Import and export**: imports from Bitwarden (JSON and CSV), Chrome, Edge and Brave,
  Firefox, 1Password, KeePass and KeePassXC, LastPass, Proton Pass (the export zip or CSV),
  and SolCrypt's own formats. Exports to
  SolCrypt JSON, CSV (Bitwarden layout) and a password-protected encrypted file. Exact
  duplicates are skipped on import.
- **Sync**: two Sol feeds (`keys` and `vault`) hold CRDT operations, so edits made on several
  devices merge, including edits made offline. Changes are pushed over Sol's events stream;
  nothing polls.
- **Auto-lock**: after a configurable number of minutes without use, on every client at once.
  The web UI hears about it live from a server-sent event stream, and the clipboard is cleared
  after a copy.
- **Autofill**: a browser extension with inline field icons, a popup, a save-login bar and
  Ctrl+Shift+L, and an Android `AutofillService` that works in apps and browsers.
- **Agent first**: every operation is an action in [app.json](app.json), reachable through
  `sol do solcrypt.* --json` with `--dry-run` and generated `--help`.

## Security model in brief

- **Sol only sees ciphertext.** The vault key (32 random bytes) is wrapped with a key derived
  from your master password by PBKDF2-HMAC-SHA256 (600 000 rounds). Items are encrypted with
  AES-256-GCM. Sol's daemon, its replication and every device's disk hold only ciphertext,
  salts and nonces.
- **The key lives only in an unlocked SolCrypt process** (the desktop app or the Android app).
  Locking, auto-lock and exit wipe the key and drop every decrypted value.
- **A copied disk is not enough.** To read it, an attacker has to guess your master password
  through PBKDF2. After 5 wrong guesses in a row, each further try waits longer.
- **Only you can call SolCrypt.** Every action requires a call from your own devices
  (`Sol-Self`); your Sol contacts can never call any of them. An agent (a Sol agent key) must
  get your approval for each action that reveals a secret or changes the vault.
- **Autofill is careful.** It fills only pages whose registrable domain matches a saved URL,
  only for `http` and `https`, and only into the top frame or a frame of the same site. A login
  saved for `https` is not filled into a plain `http` page until you confirm a warning.
- **Platform crypto only.** Go's standard library, `javax.crypto` on Android, and no
  third-party crypto code. Go and Java check the same test vectors
  ([testdata/vectors.json](testdata/vectors.json)).

The threat model is spelled out in [design/DESIGN.md](design/DESIGN.md).

## Download

### First install on Linux

Start Sol first. Run as the user who owns that node on x86_64 or aarch64.
Have `sol`, curl, Python 3.8+ and OpenSSL 3.5+ with ML-DSA-87 on PATH.
For an existing Raypass vault, complete the recovery and migration checks above first. This command cannot migrate Raypass. It leaves the optional native messaging helper and browser extensions alone.

```sh
curl -qfsSL --proto '=https' https://raw.githubusercontent.com/apv022/solcrypt/refs/heads/claude/funny-tesla-b27qm0/install.sh | sh
```

This trusts the script on the default branch. You can download and inspect
it first. It checks the stable GitHub release against Sol's pinned publisher
key and verifies the complete platform app bundle before calling
`sol app install` on the local Unix socket. Set `SOL_DIR` to select a local
profile. Avoid concurrent installs. Existing registrations are left unchanged.
Use `sol update --app solcrypt --check` and then `sol update --app solcrypt`
for later updates. No dependencies are installed.

### Other install options

Prebuilt binaries are on the [Releases page](https://github.com/apv022/solcrypt/releases): the
desktop app and native host for Linux, macOS and Windows (amd64 and arm64), the browser extension
for Chrome-family browsers and Firefox, the Android APK, and `SHA256SUMS`. Unpack the archive for
your platform and follow its `INSTALL.txt` (`sol app install solcrypt-app`, then
`solcrypt-native install` for the extension).

Releases are built by `.github/workflows/release.yml` when a `vX.Y.Z` tag is pushed, or when it is run by hand from the Actions tab with a tag name (a tag with a
`-suffix` is published as a pre-release); `scripts/release.sh 0.1.0` builds the same files into
`dist/` locally. To sign the APK with a stable key, set the repository secrets
`RAYPASS_KEYSTORE_B64` (base64 of a PKCS12 keystore), `RAYPASS_KEY_ALIAS` and
`RAYPASS_KEYSTORE_PASS`. Sol binds SolCrypt to the APK's signing certificate, so keep that key.

## Build and install on a desktop

You need Go 1.26 or later and Sol running on the machine.

```sh
make package                      # build/solcrypt-app/: app.json, the solcrypt binary, icon.svg
sol app install build/solcrypt-app
```

Then open `http://solcrypt.localhost:7777/` (or SolCrypt on Sol's home screen) and choose a master
password. Install SolCrypt the same way on each of your computers; each one unlocks with the same
master password once Sol has synced the `keys` feed. To build for another platform, set
`GOOS`/`GOARCH`: `GOOS=windows make package` names the binary `solcrypt.exe` and points
`app.json`'s `exec` at it.

Look under **All** or **Identities** for Nostr identities. Select one to copy its public npub or hex key. For portable recovery use **Encrypted backup** and keep the separate passphrase safe. Ordinary item exports exclude signing keys. There is no raw nsec copy button.

With the vault unlocked, review the requesting app or site, identity and
exact operation, then choose **Approve once** or **Deny**. This default works
on Android and the matching managed Linux extension. Other browser copies
still need the master password. For a password on every request, use
**Extension options → Nostr sign-in** or **Identities → Nostr identity →
Require password for each approval** on Android. No login grants permission
to post. Lock the vault when you leave your device.

For optional fingerprint confirmation on Android 11 or newer, open **Identities → Nostr identity**, enter your master
password and choose **Enable biometric approvals**. This opt-in applies to this vault
on this phone. Keep SolCrypt unlocked. Check the requester, the public identity
and every field before approving with a fresh strong biometric or your password.
Amethyst can ask separately to erase public social proofs. This requires fresh authentication. Decline if you want to
keep them. A Lightning address in a profile is public and unverified. No payment
is made. Use the password after enrollment changes and enable biometrics again.

**Settings → Nostr → Nostr approvals and biometrics** also opens the approval
settings on Android. Biometric vault unlock is separate. When approvals are
enabled, tap **Approve once with biometrics** after review. Password entry
stays hidden until you select **Use password or block app** or authentication
is unavailable. A locked vault rejects the request. Unlock and retry.

The Android signer and extension can pin one identity or deny
one operation for ten minutes or until lock. Denials apply to all identities
for that app or site and event kind. Reset choices under **Settings → Nostr**
on Android or **Settings → Nostr → Review** on desktop. Each signature still
requires your explicit review. A pin restricts that operation to that identity. Login never authorizes signing.

If a browser login times out during review, choose **Share public key and
allow login retries** in the approval window. That page may read the same
public key up to six more times for one minute. Reloading the page or locking
the vault ends access. Use the one-time option to decline repeats. Check the
site itself for login success. SolCrypt can confirm only that it returned a key.

For an Amethyst avatar or banner, choose a Blossom server and an image up to
20 MiB, or paste an existing HTTPS image URL. Check the hash, size, server
scope and expiry. SolCrypt refuses general HTTP authorization, including
NIP-96 upload requests with no file digest.

You can review replacement follow lists, public relay lists and reposts of
signed text notes. Check the entire list before approving. Omitted entries
will disappear, and an empty follow list unfollows everyone. Follow lists
support up to 128 tags and empty or `{}` content. Relay lists require at least
one secure WebSocket URL and support up to 32 tags. Relay metadata gives no
relay permission. Reposts require a verified signed original. The browser warns if a client
such as Primal omits the NIP-18 relay hint. Android requires the hint.
Older lists with relay maps, generic reposts, private messages, payments
and background signing remain unsupported.

## Browser extension

**Brave or Chromium on a local Linux desktop with the signed 0.3.11 app or later.**
The 0.3.10 app-only download lacked a required helper. Update SolCrypt through Sol
first. From 0.3.13 the desktop can open a private local approval page via xdg-open
when KDialog and Zenity are absent. On KDE select **Approve once** and OK in KDialog.
Simply pressing Enter leaves consent denied.

Open the local signed app and choose Settings → Browser extension → Install
or update extension. Confirm your master password and the separate desktop review. Copy the folder path. In Brave open `brave://extensions`, enable
Developer mode if allowed, select Load unpacked, then in Home press Ctrl+H to show hidden folders.
Open .solcrypt-extension, select current and click Open. Keep your existing extension installed. For subsequent updates press
Reload on its card after preparing the new version in Settings. Verify the
version and Test connection. No ZIP or terminal is required. Remote sessions,
custom profile locations, conflicting registrations and headless hosts are
unsupported. Permanent Firefox installs need a signed XPI.

**Managed updates from 0.3.13.** Select automatic refresh before approving setup.
This applies to the shared managed folder. The next signed Linux app starts
with its matching extension package and refreshes only an intact enrolled
folder. The signed helper alias follows the installed executable. In Brave,
open **Extension options → Check installed app → Reload to activate** or reload
SolCrypt at brave://extensions. Reopen existing sites. Brave can also activate
the folder at browser restart. To stop refresh, clear the box and confirm setup.

If an older standalone helper still answers Test connection but refuses Nostr,
prepare the managed folder in Settings, load that folder once if necessary,
then choose **Extension options → Connect signed helper**. The prior registration
and executable are preserved. Only an exact SolCrypt registration and compatible
local Sol configuration qualify. Unknown registrations remain untouched.

**Terminal alternative for Linux, starting with 0.3.8.** Update the signed SolCrypt
app locally through Sol first. Open your browser. In a local terminal run once

```sh
"${SOL_DIR:-$HOME/.local/share/sol}/apps/solcrypt/solcrypt" browser-setup brave
```

For Chromium replace `brave` with `chromium`. Confirm SETUP. At
`brave://extensions` use Developer mode → Load unpacked on
`~/.solcrypt-extension/current` once, if policy permits. Press Ctrl+H in Home to show hidden folders. This is the migration
from the old ZIP. Keep the existing extension installed and retain the original
folder until you verify the same ID, settings and Test connection. Never uninstall
to change paths as that can erase storage. Stop if your browser refuses adoption.

After each signed desktop app upgrade, open **Extension options → Check installed
app → Update extension**. Approve the desktop prompt (Zenity or KDialog) and
refresh open tabs after reload. No repeated ZIPs. One managed folder is shared
by enrolled browsers, so reload the extension in any other open profiles too.
To undo the last exchange, run the same command with `browser-rollback` in place
of `browser-setup brave`, confirm ROLLBACK and reload in the browser.
No browser profile is scanned. Firefox permanent installs require a signed XPI.

**Manual alternative.**

In **Settings → Browser extension**, choose Brave, Chromium or Chrome. Download the
ZIP from your trusted SolCrypt app over HTTPS or localhost. The app checks its
manifest version and public ID, and the browser compares SHA-256 before saving.
Trust comes from your installed build. The digest checks transfer integrity.
Unzip to a permanent folder, open `brave://extensions` or `chrome://extensions`,
enable Developer mode and use **Load unpacked** on the folder containing
`manifest.json`. Respect managed browser policies.

In extension options, click **Test connection**. If it already sees the right
vault, skip registration. On Linux the SolCrypt app package includes the helper.
Run this in the browser user's local terminal, replacing `brave` with `chromium`
or `chrome` as needed. Start that browser once first.

```sh
"${SOL_DIR:-$HOME/.local/share/sol}/apps/solcrypt/solcrypt-native" register brave
```

For a remote vault, pair Sol on the browser desktop and check your existing
items locally first. Never run registration on the remote server or create a
second vault. The command checks local vault status and writes a manifest for
the chosen browser plus Sol paths if missing. It preserves conflicting files.
Custom browser profile locations and sandboxed browser packages may need a
different setup. For a build without the helper, expand **Linux package missing
the helper?** in Settings. Extract the versioned helper source ZIP in its own
permanent folder and run the displayed command there with Go 1.27.5 or newer.
It builds only the helper using the standard library.

Restart the browser, test the connection again, sign in with a test account
on a trusted HTTPS site, choose **Save**, then sign out and select the saved
login from the SolCrypt field icon. Only extension options can report the
browser connection.

### Building from source

The extension holds no keys and no secrets. A native messaging host, `solcrypt-native`, runs
`sol do solcrypt.<action>` as you, so Sol's own sign-in is the gate.

```sh
make build                        # bin/solcrypt and bin/solcrypt-native
bin/solcrypt-native install        # registers the host with Chrome, Chromium, Brave, Edge, Vivaldi, Firefox
make extension                    # build/solcrypt-extension-{chrome,firefox}.zip
```

To load it in a Chrome-family browser, open `chrome://extensions`, turn on Developer mode,
choose *Load unpacked* and pick `extension/`. Firefox can load the zip as a temporary add-on.
For keeping it in Firefox, Windows registry steps, the extension IDs and the security rules
the code follows, see [extension/README.md](extension/README.md).

## Android

SolCrypt for Android ([android/README.md](android/README.md)) is a separate APK that connects
to Sol on the phone and does the same crypto in Java. It is built without Gradle:

```sh
android/toolchain.sh              # once: android.jar (API 34) and the dexer into ~/solcrypt-mobile/.toolchain
android/build.sh                  # android/build/solcrypt.apk, signed with a debug key
adb install -r android/build/solcrypt.apk
```

1. **Connect to Sol.** Install and set up Sol on the phone, open SolCrypt, tap **Connect to
   Sol** and allow it in Sol.
2. **Unlock or create a vault.** SolCrypt reads your `keys` feed first. If you already have a
   vault, unlock it with your master password. Biometric unlock can be turned on in Settings.
3. **Turn on autofill.** In SolCrypt's Settings, tap **Use SolCrypt for autofill**, or go to the
   system's *Passwords & accounts* → *Autofill service* and choose **SolCrypt**.

## Importing from other managers

Export from your old manager, then in SolCrypt open **Settings → Import**, leave **From** on
*Detect automatically* (or pick the manager) and choose the file.

**Proton Pass**: in Proton Pass open **Settings → Export**, choose **JSON** (a `.zip`, keeps
extra fields, folders and favourites) or **CSV**, and turn **encryption off** (SolCrypt can't
read PGP-encrypted exports). Enter your Proton password when asked and save the file. In SolCrypt,
**Settings → Import → Choose file…** and pick the `.zip` or `.csv` as it is (no need to unzip).
Aliases come in as logins with the alias address; passkeys and items in Proton's trash are not
imported, and SolCrypt tells you how many.

- **Bitwarden**: Tools → Export vault → `.json` or `.csv` (not the encrypted JSON).
- **Chrome, Brave, Edge**: Settings → Passwords (Password Manager) → Export passwords (`.csv`).
- **Firefox**: about:logins → ⋯ menu → Export Passwords (`.csv`).
- **1Password**: File → Export → your account → CSV.
- **KeePassXC**: Database → Export → CSV File.
- **LastPass**: Advanced options (or Account → Fix a problem yourself) → Export → `.csv`.

An export holds every password in plain text: **delete the export file** (and empty the
system trash) once the import is done.

## Use it from a terminal or an agent

Every operation is a Sol action:

```sh
sol do solcrypt.status
sol do solcrypt.unlock --args -                        # then type {"password": "…"} on stdin
sol do solcrypt.add --type login --name GitHub --user octo --pass 'S3cret!' --urls https://github.com
sol do solcrypt.add --args '{"type":"note","name":"Wi-Fi","notes":"…"}'
sol do solcrypt.list --args '{"query": "github"}'
sol do solcrypt.get --id 3fa91c20d4e5f601 --json
sol do solcrypt.totp --id 3fa91c20d4e5f601
sol do solcrypt.match --url https://github.com/login
sol do solcrypt.generate --mode words --words 6
sol do solcrypt.import --args '{"data": "…file contents…"}'
base64 -w0 export.zip | jq -Rs '{data: ., encoding: "base64"}' | sol do solcrypt.import --args -
sol do solcrypt.export --format encrypted --password '…'
sol do solcrypt.purge --all_trash --dry-run            # what would go, changing nothing
sol do --help solcrypt                                 # every action and its arguments
```

Pass secrets with `--args -` on stdin rather than in argv, where other local users can see
them in the process list.

## Develop

```sh
make dev           # the web UI on an in-memory Sol: http://127.0.0.1:8791/ and :8792/ (two
                   # devices of one person, to watch sync); the master password is printed
```

Layout: `vault/` (crypto, keyring, item model, CRDT fold), `totp/`, `gen/` (generator and
`gen/wordlist.txt`), `urlmatch/` (URL matching and `suffixes.txt`), `port/` (import and
export), the app itself at the root (`solcrypt.go`, `actions.go`, `lockstate.go`, `serve.go`,
`app.json`), `ui/` (the web UI: plain JS modules, no build step), `cmd/` (binaries),
`extension/`, `android/`.

`gen/wordlist.txt` should be the [EFF large word list](https://www.eff.org/dice). If it starts
with a `# SolCrypt FALLBACK` comment, it is a generated stand-in of the same size and entropy
per word; `make wordlist` downloads and checks the real one.

## Testing

```sh
make check                    # gofmt, go vet (Linux, Windows, macOS), go test -race ./...
make browser-test             # ui/test and extension/test in headless Chromium (go run ./cmd/browsertest)
android/test.sh               # the Android core's pure-Java tests on the JDK, against the shared vectors
android/build.sh              # the APK builds (javac with -Xlint, no invokedynamic for dx)
SOL_BIN=/path/to/sol scripts/e2e-real-sol.sh   # two real Sol daemons on loopback, every action
                              # through sol do, the native host, the live lock stream, sync both ways
```

The Go tests run against `memsol`, Sol's in-memory fake. They cover two devices of one person,
devices that set up separate vaults while partitioned, auto-lock and the lock event stream
behind a proxy like Sol's.

## Known limits

- **Firefox extension untested here.** The extension's test suite runs in headless Chromium.
  The Firefox build is generated from the same source (`cmd/extpack`) but has not been run
  in Firefox in this repository's tests.
- **Android not yet run on a device.** The Android app compiles and its core passes the
  shared tests on the JDK, but it has not been run on a phone yet.
- **Windows uses a TCP socket.** On Windows, Sol serves apps on a loopback TCP port instead
  of a Unix socket. Another local process that finds the port can talk to SolCrypt directly,
  without going through Sol's sign-in. This is Sol's design on Windows, not SolCrypt's.
- **Agent approvals need Sol v0.2.0-beta.3 or later to keep secrets off disk.** `app.json` marks
  every password, seed, key, card number, note and custom field argument `"secret": true`, and
  every action that returns a secret `output_secret`. Sol v0.2.0-beta.3 and later (apv022/sol#4)
  then keeps those only in memory while an agent's call waits for your approval, and never
  writes an approved action's output to disk. Because those values live only in memory, an
  approval with secret arguments that is still open when Sol restarts expires: the agent has to
  make the call again. Older Sol versions ignore the marks (installing still works) and store the
  call's arguments and output in `inbox.json` in plain text.
- **Only http and https pages get domain matching.** Matching by registrable domain uses a
  copy of the Public Suffix List that ships with each version (`urlmatch/suffixes.txt`), so a
  suffix added since then is not known yet. Any other scheme needs the same scheme, host and
  port. On Android 8 browsers do not report whether a page is https, so the insecure-page
  warning is not shown there.
- **On Android, only browsers SolCrypt knows by their signing certificate get site matches**
  (`android/src/app/solcrypt/core/BrowserCerts.java`). In any other browser you pick the login
  yourself from the search each time.
- **Two vaults set up offline need recovering.** If two devices each set up a vault before
  they ever synced, the earlier vault wins. The other vault's items are kept but cannot be
  read with the winner's key. `solcrypt.status` lists them in `orphaned_keyrings`;
  `solcrypt.recover` (or Settings → *Recover items from another vault*) copies them in with the
  other vault's master password.
- **Old ciphertext stays readable with the old password.** Changing the master password
  re-wraps the vault key but does not re-encrypt history. Someone who knew the old password
  and copied your data before the change can still read what it held then. Every synced
  password manager has this limit.
