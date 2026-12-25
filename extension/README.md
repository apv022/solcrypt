# SolCrypt browser extension

Fills and saves logins from SolCrypt in Chrome, Chromium, Brave, Edge, Vivaldi and Firefox
(Manifest V3, one source tree). The extension holds no secrets and no keys: it asks the
**native messaging host** `solcrypt-native` (`cmd/solcrypt-native`), which runs
`sol do solcrypt.<action> --args - --json` as you. Sol's own sign-in is the gate, exactly as for
an agent or you on a terminal. The contract is `design/DESIGN.md`, "Browser extension".

```
extension/
  manifest.json        Chrome manifest (cmd/extpack derives the Firefox one)
  background.js        native port, frame policy, fill/save flows, menu, Ctrl+Shift+L
  content.js           form detection, inline icon + dropdown (closed shadow root), save bar
  lib/                 pure logic, classic scripts shared by background, content and tests
    urlmatch.js        URL / registrable-domain matching (mirrors urlmatch/)
    forms.js           login form detection and filling
    messages.js        validation of every message the background accepts
    native.js          native port client: ids, timeouts, disconnects
  popup/               unlock, this site's logins, search, generator, lock
  options/             native host install steps and a connection test
  offscreen/           Chrome only: clears the clipboard after a copy
  ui/tokens.css        a copy of the Sol ui/kit tokens the pages use
  test/                browser test suite (test/index.html) and the form fixture page
```

## Extension IDs

| Browser | ID |
|---|---|
| Chrome family (unpacked folder or the zip) | `nophamhaahdfdhocbagichcklnlnngdi` |
| Firefox | `raypass@raypass.app` |

The Chrome ID follows from the public key in `manifest.json` (`"key"`), so every unpacked
install gets the same ID and `solcrypt-native install` can allow it without asking. The private
key is not in the repository and is not needed: Chrome only needs the public key for an unpacked
extension. A build published through the Chrome Web Store gets the store's ID instead; pass it
with `solcrypt-native install --extension-id <id>` (repeatable).

## 1. Install the native host (once per computer)

```sh
make build                       # or: go build -o bin/solcrypt-native ./cmd/solcrypt-native
bin/solcrypt-native install       # writes the host manifests, remembers where sol is
```

`install` writes `app.solcrypt.native.json` for every browser whose profile folder exists
(`--all` for all of them):

| | Linux | macOS |
|---|---|---|
| Chrome | `~/.config/google-chrome/NativeMessagingHosts` | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts` |
| Chromium | `~/.config/chromium/NativeMessagingHosts` | `~/Library/Application Support/Chromium/NativeMessagingHosts` |
| Brave | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts` | `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts` |
| Edge | `~/.config/microsoft-edge/NativeMessagingHosts` | `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts` |
| Vivaldi | `~/.config/vivaldi/NativeMessagingHosts` | `~/Library/Application Support/Vivaldi/NativeMessagingHosts` |
| Firefox | `~/.mozilla/native-messaging-hosts` | `~/Library/Application Support/Mozilla/NativeMessagingHosts` |

On Windows it writes the two manifests to `%LOCALAPPDATA%\SolCrypt\NativeMessagingHosts` and
prints the `reg add` commands that register them under `HKCU\Software\…\NativeMessagingHosts`.

The manifests point at the binary you ran, so run `install` from where it will stay (not a
`go run` build). The host looks for `sol` in `$SOL_BIN`, then where `install` found it, then
`PATH`, then the usual places (`~/.local/bin`, `~/go/bin`, `/usr/local/bin`, Homebrew). It passes
`SOL_DIR` through, and remembers the `SOL_DIR` that was set when you ran `install` (in
`~/.config/solcrypt/native.json`), because a browser started from the desktop often has neither
your shell's `PATH` nor its environment. `solcrypt-native uninstall` removes it all again.

Browsers installed as Flatpak or Snap packages run in a sandbox that cannot start host
programs without extra permissions; use the distribution package or the vendor's build.

## 2. Load the extension

Build the zips (no build step besides zipping): `make extension`, or
`go run ./cmd/extpack` → `build/solcrypt-extension-chrome.zip` and
`build/solcrypt-extension-firefox.zip`.

**Chrome, Chromium, Brave, Edge, Vivaldi**: open `chrome://extensions` (`brave://extensions`,
`edge://extensions`), turn on *Developer mode*, then *Load unpacked* and pick the `extension/`
folder (or unzip `solcrypt-extension-chrome.zip` somewhere and pick that). The ID shown must be
`nophamhaahdfdhocbagichcklnlnngdi`.

**Firefox** (128 or later): for a try-out, open `about:debugging#/runtime/this-firefox`,
*Load Temporary Add-on…*, and pick `build/solcrypt-extension-firefox.zip` (it stays until
Firefox restarts). To keep it, sign the zip as an unlisted add-on on addons.mozilla.org
(`web-ext sign` or the developer hub) and install the signed `.xpi`; Firefox Developer Edition
and Nightly also accept unsigned add-ons with `xpinstall.signatures.required` set to false.
Firefox asks for the site access on install; allow it on all sites so the form icons appear.

Then open the extension's options page and press **Test connection**: it walks the whole path
(extension → host → sol → SolCrypt).

## Using it

- A small SolCrypt icon appears in login fields; click it for this site's logins.
- **Ctrl+Shift+L** fills the best login (Cmd+Shift+L on macOS); **Ctrl+Shift+Y** opens the popup.
- Right-click a field: *Fill with SolCrypt*.
- The popup unlocks the vault, lists this site's logins (fill, copy username, password, live
  one-time code), searches the whole vault and generates passwords. Copied secrets are cleared
  from the clipboard after SolCrypt's `clip_clear` setting (30 s by default).
- After you sign in with a login SolCrypt does not know, a bar offers to save it. Nothing is
  saved until you click *Save* (in the bar or in the popup).

## Security rules the code keeps

- Credentials go only to the frame that asked, and only to the top frame or a frame of the
  same registrable domain. The URL given to `solcrypt.match`, `solcrypt.fill` and
  `solcrypt.save_login` is the one the browser reports for the frame (`sender.url`), never one
  the page could supply; the vault itself refuses to fill an item whose URLs do not match.
- Content scripts can ask only for their own frame's matches and fills; every other action is
  for the extension's own pages, and the host forwards only the ten actions DESIGN.md lists.
- Everything drawn into a page lives in a closed shadow root and reacts only to real clicks
  (`isTrusted`). No secret is written into the page except the value of the field being filled.
  The master password is typed only into the popup, never into a page.
- A login saved for `https` offered on a plain `http` page of the same site is marked
  *Not secure*; filling it (or copying its password) needs a second click on *Fill anyway* in the
  popup, and only then does the background send `allow_insecure` to `solcrypt.fill`, once, for the
  frame and login the popup named. The page's own panel only points to the popup.
- A click on the panel or the save bar counts only when the person could see them: not when the
  page faded, moved or covered SolCrypt's element (Firefox cannot tell about covering).
- Sandboxed frames are never filled, whatever address they carry. A generated password goes only
  to a page of the origin it was made for. A submitted login nobody answers about is forgotten
  after five minutes, and a page that submits forms by itself is not listened to.
- The extension never calls the vault on its own (no badge counts on navigation), so SolCrypt's
  auto-lock still locks an idle vault.

## Tests

```sh
make browser-test                 # runs extension/test/index.html with the other suites
go test ./cmd/solcrypt-native ./cmd/extpack
```

`test/index.html` covers URL matching, message validation, the native client and the form
detector against `test/forms.html` (hidden and off-page honeypots, search boxes, sign-up and
change-password forms, multi-step logins, one-time-code fields, split code boxes, form-less
pages, fields added later, a React-style value tracker). Serve the repository root with any
static server and open the page to run it by hand.

## Known gaps

- The clipboard is cleared unconditionally when the timer runs out (reading it first to check it
  still holds our copy would need the "read clipboard" permission).
- Firefox's sandboxed builds (Flatpak, Snap) cannot start native hosts; see above.
- Forms inside closed shadow roots of the page, and cross-site login iframes (by design), are
  not filled.

## Linux managed unpacked updates and hardware smoke test

See the repository README for the one-time setup. This mode requires a standard
user-owned local Sol installation, profile and home directory, a filesystem with
atomic directory exchange and a desktop with KDialog, Zenity or xdg-open. Use only your
verified installed SolCrypt app. The old ZIP and the standalone native helper
cannot perform setup. The updater has its own extension-only native host.

On Arch, use an isolated OS account, disposable Brave profile and test Sol vault.
1. Load 0.3.7, record its ID and a harmless extension storage preference. Check
   a dummy login and NIP-07 with a local HTTPS test client. Keep the extension.
2. Install signed 0.3.13 or later locally, use Settings → Browser extension → Install or update, confirm and load the current
   directory once. Confirm the same ID and preference. Test connection.
3. With the next verified build, check from Settings, cancel the desktop prompt,
   verify no change, then approve and click Reload in Brave. Verify reload, ID, storage, fill, login save,
   owner-approved NIP-07 and revocation after refreshing the page.
4. Confirm browser-rollback and reload. Try a changed file in a disposable copy
   and confirm refusal. Verify a policy-managed browser cannot be enrolled
   against its policy. Do not enable developer mode where prohibited.

### Signing in to a Nostr site

Unlock the local SolCrypt vault, open the HTTPS site in a regular browser
window and select browser extension login. Check the exact origin in the
SolCrypt window, choose your public identity and press **Approve once**.
On a matching managed Linux installation that is sufficient. To require the
password too, select **Extension options → Nostr sign-in → Require the vault
password**. Other copies require it each time. Never enter it on the site. Closing the
window denies the request. Review a public key, profile (0), note (1), follow list (3),
signed note repost (6), reaction (7), event comment (1111), public relay list
(10002) or article (30023). A shop's listing, delete, code, upload, review
or report, and messages about an order, are shown in plain words, with the raw request below them. Pinning an identity restricts the operation to
that key and still requires confirmation.
Denying an operation for ten minutes covers every identity for that origin
and operation or kind. Open **Settings → Nostr → Review → Reset to ask**
to remove a choice. Locking the vault clears these temporary choices. Each decision expires within a minute. Sites may
give up sooner. Primal web source 17de99fb races login against three seconds
and retries, with an eight-second timeout on its signer call.

On Primal, a fresh visit may request a public key immediately. As a guest,
choose **Get Started → Advanced login options → Browser Extension → Login Now**.
Only approve a request you intended. Browser tickets belong to the separate
extension window and never appear in the web app's Settings → Review list.

If nothing opens, select **SolCrypt → Nostr sign-in** in the Brave toolbar
on that tab. It checks the top-frame bridge and which provider the page sees.
A page can spoof this indicator. Always verify the origin in the extension
window. If another provider owns window.nostr, check other signer extensions.
If the bridge is missing, check site access and reload after updating.

**Extension options → Test connection** checks the native helper and vault.
The Nostr section shows the latest public-key and overall outcomes across tabs for ten
minutes, including a locked vault, no matching identity, blocked site,
loss of focus or expiry. If the answer was returned but the site timed
out, try login again on the same page.

**Several questions in a row.** One action on a site can need several
approvals. They come one after the other in the same window, and it says how
many are waiting. Deny ends all of them. After three noes in two minutes the
site has to wait.

**What a site can remember.** *Share and remember* lets this site read the
same public key again, for 8 hours at most. *Share once* doesn't. The box
under an order message lets it open messages about orders to that identity,
for an hour at most. Both end when SolCrypt locks or restarts, when you block
the site, or with **Settings → Nostr → Review → Reset to ask**. Every
signature is still asked about.

**After an update** the extension's folder is replaced by itself. Until the
extension is reloaded it runs the old version, and Options says so: press
**Check installed app**, then **Reload to activate**, and reload the site's tab.
Restarting the browser does the same.

For the Linux Brave or Chromium managed extension, paste the Options address
from local Settings in a new tab, or right-click the SolCrypt toolbar icon
and choose Options. **Open SolCrypt** goes back to the vault. Use **Test
connection** here. If the original registration refuses Nostr, choose
**Connect signed helper** under **Nostr sign-in**. The extension checks the
managed receipt and matching host, reloads and attempts to return to Options.
If the tab stays closed, reopen it. Check for **Signed helper active**, then
reload the requesting site. The original registration remains intact.
