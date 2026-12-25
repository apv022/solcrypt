# Raypass: design

Status: the contract every part of Raypass is built against (Go app, web UI, browser extension,
Android). If code and this file disagree, the code is wrong; change this file first.

Raypass is a password manager that is a **Sol app** (github.com/apv022/sol, design/API.md there).
It uses only Sol's public app API (`sdk/go/...`, `ui/kit`), never Sol's `internal/`. Sol carries
the bytes between the person's devices; Raypass makes sure Sol only ever carries ciphertext.

## What it does

- Logins (username, password, URLs, TOTP, notes, custom fields, password history)
- Secure notes (free text)
- Crypto wallets (seed phrase, private key, address, network, notes)
- Cards (holder, number, expiry, CVV, notes) and identities (name, email, phone, address)
- TOTP codes (RFC 6238, SHA1/SHA256/SHA512, 6–8 digits, any period; `otpauth://` URIs and bare
  base32 secrets; Steam Guard codes as `steam://SECRET`)
- Password and passphrase generator (crypto/rand, no modulo bias; EFF large wordlist)
- Folders, favourites, tags, trash (restore / purge), search
- Health report: weak, reused, and old passwords; items with a TOTP-able site but no TOTP is out
  of scope (no network)
- Import: Bitwarden JSON (unencrypted), Bitwarden CSV, Chrome/Edge/Brave CSV, Firefox CSV,
  1Password CSV, KeePass(XC) CSV, LastPass CSV, Proton Pass JSON (the zip or its data.json,
  unencrypted) and CSV, Raypass JSON. Export: Raypass JSON, CSV, and an
  encrypted Raypass export (password-protected, same crypto as the vault)
- Autofill: the browser extension on desktop (Chrome, Chromium, Brave, Edge, Firefox) and an
  Android AutofillService
- Every operation is a Sol action reachable from `sol do raypass.* --json`

## Threat model, in one paragraph

Sol's daemon, its feed store, its replication and every device's disk only see ciphertext and the
KDF salt. The vault key exists in memory only in an unlocked Raypass process (desktop app or
Android app), and is wiped on lock, auto-lock and exit. Someone who copies a device's disk needs
to brute-force the master password through PBKDF2 (600 000 rounds). While unlocked, anything
that can call `raypass.*` actions as the person (the person's own Sol UI, `sol do` by the same OS
user, the browser extension through `sol do`) can read secrets: that is the same as any
unlocked password manager. Agents (Sol agent keys) must get the person's approval for every
action that reveals a secret or changes the vault (`"approval": "agents"`). Peers (other
people) can never call any Raypass action: every handler requires `Sol-Self: 1`.
`app.json` marks every secret argument `"secret": true` (passwords, the import file, and each
secret field of `add`, `update` and `save_login`) and every action whose output is a secret
`output_secret` (`get`, `fill`, `totp`, `export`, `generate`), so while an agent's call waits for
approval Sol keeps those values in memory only and never writes them to its inbox on disk
(Sol API.md §8–9, Sol v0.2.0-beta.3 and later). `manifest_secret_test.go` keeps the marks in place.

## Crypto (the interop contract; Go, Java and tests must agree byte for byte)

All base64 is standard base64 **with padding** (RFC 4648 §4). All JSON is UTF-8.

### Master key

```
salt      = 16 random bytes (stored in the keyring)
mk        = PBKDF2-HMAC-SHA256(password UTF-8 bytes, salt, iter, 32 bytes)
```
`iter` is stored in the keyring (default 600 000, minimum accepted 100 000). The password is
used as given (no normalization other than UTF-8 encoding; the UIs must not trim it).

Why PBKDF2 and not Argon2id: it is in Go's standard library (`crypto/pbkdf2`), in Android
(`SecretKeyFactory "PBKDF2WithHmacSHA256"`) and in WebCrypto, so every part of Raypass derives
keys with a platform implementation and no third-party code. Bitwarden made the same choice.

### Vault key and the keyring

The vault key `vk` is 32 random bytes made once at setup. It never changes (changing the master
password re-wraps it), so every entry ever written stays readable.

```
wrap   = AES-256-GCM(key = mk, nonce = 12 random bytes, plaintext = vk, aad = "raypass/keyring/v1")
check  = HMAC-SHA256(key = vk, "raypass/check/v1")   (lets a device tell a wrong password from a corrupt keyring;
                                                      GCM failing already tells it, check is for vk sanity)
```

Keyring entry body (feed `keys`):
```json
{"v": 1, "type": "keyring", "id": "<16 hex: keyring id, random per vault>",
 "kdf": {"alg": "pbkdf2-sha256", "iter": 600000, "salt": "<b64 16 bytes>"},
 "nonce": "<b64 12 bytes>", "wrapped": "<b64 ciphertext+tag of vk (48 bytes)>",
 "check": "<b64 32 bytes>",
 "stamp": {"w": 1795121162000, "c": 0, "d": "<device id>"}}
```
The current keyring is the one with the greatest `stamp` (crdt.Stamp order: w, then c, then d).
A password change appends a new keyring entry with the same `id`, a new salt, nonce and wrap.
Since vk never changes, every keyring of a vault has the same `check`: a keyring with the vault's
`id` whose `check` differs from that of the vault's first (smallest-stamp) keyring is ignored, so
a broken or stray write can neither lock the person out nor make a device write entries under
another key.
If entries with **different** `id`s exist (two devices set up a vault while offline), the one
with the smallest stamp wins and Raypass refuses to set up again; the other vault's items are
reported by `raypass.status` as `orphaned` (not readable; `orphaned_keyrings` lists the other
vaults' keyring ids) – we never silently lose them: its entries stay in the feed, and
`raypass.recover` with the other vault's master password copies its items into this vault.

### Vault entries

Feed `vault`. Each entry body:
```json
{"v": 1, "k": "<keyring id>", "n": "<b64 12-byte nonce>", "c": "<b64 AES-256-GCM ciphertext+tag>"}
```
`c = AES-256-GCM(key = vk, nonce = n, plaintext = P, aad = "raypass/vault/v1")` where `P` is the
UTF-8 JSON of a batch of CRDT map ops, exactly the SDK's `crdt.MapOp` shape:
```json
{"ops": [{"key": "i.3fa91c20d4e5f601.name", "value": "GitHub", "stamp": {"w": 1795121162000, "c": 0, "d": "<device>"}},
         {"key": "i.3fa91c20d4e5f601.pass", "delete": true, "stamp": {...}}]}
```
Entries larger than Sol's 64 KiB body limit are split into several entries (a batch is only a
grouping; ops are independent). Nonces are random: AES-GCM with random 96-bit nonces is safe far
beyond any vault's number of entries.

State is a single LWW `crdt.Map` folded from every op of every entry (any order, idempotent).
Comparing stamps: `w`, then `c`, then `d` (string compare). A device must `Observe` every stamp
it applies into its HLC clock so its next write wins over what it has seen. So a far-future
stamp (a device whose clock ran years ahead) does not freeze a field: every device's clock
follows it and later writes still win. Stamps are not clamped to local time, because devices
must converge on the same state whatever their clocks say. (Only a stamp whose counter is near
2^32 could make an observing clock's counter wrap; ops are inside the AES-GCM ciphertext, so
only a holder of the vault key, one of the person's own devices, could write one.)

### Encrypted export file

```json
{"raypass_export": 1, "kdf": {"alg": "pbkdf2-sha256", "iter": 600000, "salt": "<b64>"},
 "nonce": "<b64>", "data": "<b64 AES-256-GCM(key = PBKDF2(export password), plaintext = Raypass JSON export, aad = \"raypass/export/v1\")>"}
```

## Item model (keys of the map)

`<id>` is 16 lowercase hex chars (8 random bytes). An item exists once `i.<id>.type` is set.

| Key | Value |
|---|---|
| `i.<id>.type` | `login`, `note`, `card`, `identity`, `wallet` |
| `i.<id>.name` | display name |
| `i.<id>.folder` | folder name ("" = none). Folders are just names (`Work/Servers` allowed) |
| `i.<id>.fav` | bool |
| `i.<id>.tags` | array of strings |
| `i.<id>.notes` | free text (the whole body of a secure note) |
| `i.<id>.fields` | array of `{"name","value","hidden":bool}` |
| `i.<id>.created`, `i.<id>.updated` | ms since epoch |
| `i.<id>.trashed` | ms since epoch, `0` = not in trash |
| login: `user`, `pass`, `urls` (array of strings), `totp` (otpauth URI, `steam://…` or base32), `history` (array of `{"pass","until"}` newest first, at most 20) |
| card: `holder`, `number`, `exp` (`MM/YY`), `cvv`, `brand` |
| identity: `first`, `last`, `email`, `phone`, `address`, `company` |
| wallet: `seed` (seed phrase), `privkey`, `address`, `network` (e.g. `bitcoin`, `ethereum`), `passphrase` (BIP39 25th word), `derivation` |
| `s.auto_lock` | settings, synced: minutes (default 15, 0 = never) |
| `s.clip_clear` | seconds before the UI clears a copied secret (default 30) |

A **purge** deletes every key of the item (map tombstones; the ciphertext of old values stays in
the feed history, which is why changing the master password does not make old ciphertext safe
from someone who already knows the old password – documented, same as every synced manager).

Changing `pass` of a login appends the previous one to `history`.

## Lock state (per Raypass process)

- `raypass.setup` creates the keyring (refused if one exists), then the vault is unlocked.
- `raypass.unlock` derives mk, unwraps vk, folds the vault. Wrong password: `unauthorized`.
  After 5 failures in a row each try waits 2^(n-5) s (cap 60 s) before answering.
- Auto-lock after `s.auto_lock` minutes without use; `raypass.lock` at once. Use is any action
  that needs the vault, plus `setup`, `unlock`, `change_password` and `settings`; `status`,
  `generate` and `lock` are not use, so a client that only shows the lock state never keeps the
  vault open. `raypass.status` reports `locks_in`, the seconds left (0 when locked or never). No
  client locks the vault because it was idle itself (another client may be using it). Lock
  zeroes vk and drops all decrypted state (the folded map is rebuilt on unlock).
- Live lock state: `GET /lockstate` on the app's UI origin is a `text/event-stream` (Sol-Self
  only, like every action) that sends `data: {"locked","locks_in"}` at once and again whenever
  the vault locks or unlocks or the auto-lock deadline moves, with a `: keepalive` comment every
  25 s. The web UI follows it (EventSource, reopened with backoff if refused): locked wipes and
  shows the unlock screen; unlocked by another client while it shows the unlock screen opens
  the vault. It keeps no timer and never polls. Sol's daemon proxies app origins with
  `httputil.ReverseProxy`, which flushes `text/event-stream` responses as written, so the
  stream works through it (the tests run it behind such a proxy).
- While locked, actions that need the vault answer `{"error":{"code":"forbidden","message":"locked"}}`
  (HTTP 403, message exactly `locked`), so clients can show the unlock screen.
- Ciphertext entries keep arriving while locked (events stream); they are stored as ciphertext
  and decrypted on unlock.

## Feeds and sync

Feeds `keys` and `vault`, owned by the person, written by every device of the person, never
shared with anyone. Start: read both from pos 1; live: the events stream (`entry` events for both
feeds), never polling. Every action first drains what the stream has not delivered yet.

## Actions (app id `raypass`)

Every action requires `Sol-Self: 1` (else `forbidden`). "Vault" means it answers `locked` while
locked. Secrets are only in outputs of actions marked **reveals**; those are `approval: agents`.

| Action | Effect | Input | Output |
|---|---|---|---|
| `solcrypt.browser_extension` | read | optional `helper_source` | `{"version","sha256","data"}` (base64 ZIP, self only, works locked, no activity or host writes) |
| `raypass.status` | read | – | `{"initialized","locked","items","trash","orphaned","orphaned_keyrings","auto_lock","clip_clear","kdf_iter","locks_in"}` |
| `raypass.setup` | write, agents | `password` | `{"ok":true}` (unlocked) |
| `raypass.unlock` | write, agents | `password` | `{"ok":true}` |
| `raypass.lock` | write | – | `{"ok":true}` |
| `raypass.change_password` | write, agents | `old`, `new`, `iter?` | `{"ok":true}` |
| `raypass.list` | read, vault | `query?`, `type?`, `folder?`, `fav?`, `trash?` (bool), `url?` | `[{id,type,name,user,urls,folder,fav,tags,has_totp,updated,trashed}]` (no secrets; `user` is shown, it is not a secret here). Sorted: favourites, then name |
| `raypass.get` | read, vault, **reveals** | `id` | the whole item: `id`,`type`,`name`,`folder`,`fav`,`tags`,`notes`,`fields`,`created`,`updated`,`trashed` and every field of its type (`""`/`[]` when unset), so the shape is fixed per type |
| `raypass.add` | write, vault, agents | `type`, `name`, and any fields of the type | `{"id"}` |
| `raypass.update` | write, vault, agents | `id` + fields to set (`null` clears a field) | `{"id"}` |
| `raypass.trash` | write, vault, agents | `ids` | `{"trashed": n}` |
| `raypass.restore` | write, vault, agents | `ids` | `{"restored": n}` |
| `raypass.purge` | destructive, vault, agents | `ids` (must be in trash) or `all_trash: true` | `{"purged": n}` |
| `raypass.generate` | read | `mode` (`chars`/`words`), `length` (chars, 4–128, default 20), `upper`,`lower`,`digits`,`symbols` (bools, default true), `avoid_ambiguous`, `words` (3–20, default 5), `separator` (default `-`), `capitalize`, `number` | `{"password","entropy_bits"}` |
| `raypass.totp` | read, vault, **reveals** | `id` | `{"code","period","remaining","digits"}` |
| `raypass.match` | read, vault | `url` | logins whose URLs match (see below), like `list` rows, best match first; a row also has `"insecure": true` when `url` is plain `http` and the login matches it only through `https` URLs |
| `raypass.fill` | read, vault, **reveals** | `id`, `url`, `allow_insecure?` | `{"user","pass","totp"?}`; refuses (`forbidden`, "url does not match") unless one of the item's URLs matches `url`, and (`forbidden`, "insecure page") an insecure match (as in `match`) unless `allow_insecure: true` |
| `raypass.save_login` | write, vault, agents | `url`, `user`, `pass`, `name?` | `{"id","created":bool}`; updates the pass of an existing login with the same user and matching URL (history kept), else adds one named after the host |
| `raypass.folders` | read, vault | – | `[{"name","count"}]` |
| `raypass.health` | read, vault | – | `{"weak":[ids],"reused":[[ids]],"old":[ids],"score"}` (no secrets) |
| `raypass.export` | read, vault, **reveals** | `format` (`json`,`csv`,`encrypted`), `password` (for encrypted) | `{"data","filename"}` |
| `raypass.import` | write, vault, agents | `format` (`auto`,`bitwarden_json`,`bitwarden_csv`,`chrome_csv`,`firefox_csv`,`1password_csv`,`keepass_csv`,`lastpass_csv`,`protonpass_json`,`protonpass_csv`,`raypass_json`,`raypass_encrypted`), `data`, `encoding?` (`text` default, `base64` for binary files such as a zip), `password?` | `{"imported": n, "skipped": n, "format", "notes": [..]}` (`format` is the detected one; exact duplicates of items already in the vault, and Raypass JSON ids already present, are skipped; `notes` says what the file held that could not be imported, e.g. "3 passkeys were not imported", `[]` when nothing) |
| `raypass.settings` | write, vault, agents | `auto_lock?`, `clip_clear?` | the settings |
| `raypass.recover` | write, vault, agents | `password` (the orphaned vault's master password), `keyring?` (one of `orphaned_keyrings`) | `{"recovered": n, "skipped": n}`: the orphaned vault's entries are decrypted with its own key and its live items re-added here with new ids; exact duplicates of live items are skipped, so running it twice adds nothing. Wrong password: `unauthorized` (counts toward the unlock backoff); no such orphaned vault: `not_found` |

All write actions honour `Sol-Dry-Run: 1` (describe, change nothing): they validate exactly as
the real call would and answer `{"dry_run": true, "would": {...}}`, which names fields but never
echoes a secret value.

Notes fixed by the Go implementation (the table above is authoritative for shapes):

- Approval: every action that reveals a secret **or changes the vault** is `approval: agents`, as
  the threat model says (only `raypass.lock` among the writes is not).
- `raypass.setup` and `raypass.change_password` refuse a new master password shorter than 8
  characters (`bad_request`). `setup` when a keyring exists: `conflict`. `unlock` or
  `change_password` with no vault: `not_found`. A wrong (old) password: `unauthorized`; the
  backoff counts failures of both, per Raypass process, in memory.
- `raypass.status` while locked reports `items` and `trash` as 0, and the settings last seen
  unlocked (defaults before that). `orphaned` counts vault entries under another keyring id, plus
  (while unlocked) entries of this vault that failed to decrypt; it stays non-zero after
  `raypass.recover` (the entries are never removed). `orphaned_keyrings` is `[]` when there are
  none. The web UI's Settings shows "Recover items from another vault" while it is non-empty.
- `list`/`match` rows: `user` is the login's user, a card's holder, or an identity's
  "first last". `fill` works on logins not in the trash only.
- Errors for unknown items are `not_found`; bad input `bad_request`.
- CSV export uses Bitwarden's CSV layout (most managers read it). It has only logins and notes,
  so cards, identities and wallets are written as notes with their fields as `name: value` lines
  in the `fields` column, and a login's extra URLs as `url: …` fields. Nothing is lost.
- Exports contain the items not in the trash.
- Proton Pass import (format from Proton's own exporter, ProtonMail/WebClients
  `packages/pass/lib/export`): `protonpass_json` takes `Proton Pass/data.json` as text or the
  whole export zip (`encoding: base64`). Zip limits: at most 20 000 entries, and only data.json
  is decompressed, capped at 64 MiB whatever the headers claim (attachments are not read). An
  encrypted export (an armored PGP message, a zip holding `Proton Pass/data.pgp`, or
  `"encrypted": true`) is `bad_request` "Proton Pass encrypted exports aren't supported: export
  again with encryption turned off" (no OpenPGP in the stdlib). `auto` detects the zip magic
  `PK\x03\x04`, PGP armor, a JSON object with `vaults`, and the CSV header
  (`type,name,url,[autofillUrls,]email,username,password,note,totp,createTime,modifyTime,vault`).
  Mapping: vault name → folder (Proton folders inside it become `Vault/Folder/Sub`; a `/` in a
  name becomes `-`); `pinned` → `fav`; login → login with `user` = `itemUsername`, else
  `itemEmail` (both and different: the email also as field "Email"), `urls` from `autofillUrls`
  (modes Default, Exact, StartWith, ExactPath) or `urls`; Never/Pattern/RegEx URLs become a
  text field "URL (not autofilled)"; note → note; creditCard → card (`expirationDate`
  `YYYY-MM` → `MM/YY`, `cardType` 2/3/4 → Visa/Mastercard/American Express, PIN as hidden field);
  identity → identity (first+middle / last, else `fullName` split at the last word; address
  parts joined; other non-empty values and all extra details/sections as fields, SSN, passport
  and licence numbers hidden); alias → login with `user` = the alias address and a note saying
  it is a Proton Pass alias; sshKey, wifi, custom → note with their values as fields (private
  key and Wi-Fi password hidden). `extraFields` → fields (hidden stays hidden; timestamp as its
  text; a totp field becomes the login's TOTP when it has none, else a hidden field). Trashed
  items (`state` 2) are not imported (Proton's trash is for things you deleted) and are counted
  in `notes`, as are passkeys (they can't leave the authenticator's format) and file
  attachments. Unknown item types are counted in `skipped`. CSV exports carry no extra fields,
  pins or trash; a card's or identity's `note` cell is the JSON of its content.
- CSV export defuses spreadsheet formulas in the columns a web page can influence (through
  `save_login`) or a hostile import can carry: `folder`, `name`, `login_uri` and `login_username`
  get a leading `'` when they start with `=`, `+`, `-`, `@`, tab or CR (after any `'`s).
  Passwords, TOTP, notes and fields are written unchanged (changing a secret would corrupt it in
  the manager the file is for). Bitwarden CSV import removes that one `'`, so a Raypass round trip
  is exact.

### URL matching

Normalize: lowercase scheme and host, default scheme `https`. Two URLs match when their
**registrable domain** is equal (eTLD+1 by the Public Suffix List, wildcards, exceptions and private
suffixes such as `github.io` included; else last two labels), or for IP
addresses and `localhost`, host and port are equal. Android apps are URLs `androidapp://<package>`
and match exactly. Registrable-domain matching is for `http`/`https` only: a URL with any other
scheme (`javascript://bank.com/`, `ftp://bank.com`) matches only the same scheme, host and port.
The list is embedded (`urlmatch/suffixes.txt`, `extension/lib/suffixes.js`), never fetched; `go run
./cmd/suffixes` writes both from a newer copy of it.

**Equivalent domains.** A few groups of registrable domains are one account
(`urlmatch/equivalent.txt`, one group per line: `x.com twitter.com`; `google.com youtube.com
gmail.com`; `microsoft.com live.com outlook.com hotmail.com xbox.com office.com`; `apple.com
icloud.com`; `facebook.com messenger.com`). Two web URLs whose registrable domains are different
members of one group match, ranked below a same-domain match. Only groups where the same sign-in
clearly works everywhere are listed: no regional shops (amazon.de is not amazon.com), no sister
apps with their own accounts (instagram.com). The Go app, the extension (`lib/urlmatch.js`) and
Android (`core/UrlMatch.java`, packed as `res/raw/equivalent.txt`) use the same file; tests keep
the copies equal. The extension's frame policy (which frames may be filled) still uses the
registrable domain alone.

Scores (`urlmatch.Match`): 3 same host (`www.` ignored) or the same app, 2 same registrable
domain, 1 equivalent domains, 0 no match. Best-match ordering: highest score, then by name.

**Insecure pages.** A login whose matching URLs are all `https` offered on a plain `http` page
of the same site (a downgraded or misconfigured page: anyone on the network reads what is
typed there) is *insecure*: `raypass.match` marks the row `"insecure": true` and `raypass.fill`
answers `forbidden` "insecure page" unless called with `allow_insecure: true`. A login that also
has an `http` URL matching at least as well was saved for that page on purpose and is not insecure.
Clients send `allow_insecure` only after the person confirmed a warning ("Fill anyway" in the
extension's popup; Android's picker asks the same way). `save_login` from such a page never changes
an insecure match, nor says whether its password is the same: it adds a login for that page.
The web UI does not fill pages and is unaffected.

## Web UI (served by the app at `/`, opened at `http://raypass.localhost:7777/`)

Plain JS modules, `ui/kit` tokens and components (`/kit/...` served from `ui/kit`'s embed), the
SDK's `sol.js` bridge for action calls, no build step, no third-party JS. Screens: setup, unlock,
vault (sidebar: All, Favourites, Logins, Notes, Cards, Identities, Wallets, folders, Trash,
Generator, Health, Settings), list with search, item detail with copy buttons, reveal toggles,
live TOTP ring, edit forms per type, generator, import/export. Clipboard is cleared after
`s.clip_clear` seconds (only if it still holds what we copied). Locks itself on the `locked` error
from any call and on a locked state from `/lockstate`. Every value from data is escaped (textContent, never innerHTML with data).

## Browser extension (`extension/`, Manifest V3, Chrome family and Firefox)

Settings offers the Chromium ZIP from the running build. Its manifest version and
public ID must match the app and host. The optional helper source comes from the
same build. The desktop-only Linux command `solcrypt-native register brave`
(also `chromium` or `chrome`) targets one existing profile and requires an existing
local vault. Neither the web app nor a native messaging request can invoke it.

The extension holds no secrets and no keys. It talks to a **native messaging host**,
`raypass-native` (Go, stdlib only, `cmd/raypass-native`), which runs
`sol do <action> --args - --json` with the arguments on stdin (never argv) and returns the JSON.
So the extension reaches Raypass exactly the way an agent or the person on a terminal does, and
Sol's own sign-in (the admin token of the OS user) is the gate. Host name:
`app.raypass.native`. Only actions `raypass.status`, `unlock`, `lock`, `match`, `fill`,
`save_login`, `generate`, `totp`, `list`, `get` are forwarded; anything else is refused by the host.

- Content script: finds login forms (password inputs, their username fields, TOTP fields by
  `autocomplete="one-time-code"` and name heuristics), shows a small inline icon in the field,
  fills on request (dispatching `input`/`change` events), and offers to save a submitted login
  (asks the background, which shows a bar; nothing saved without a click).
- Popup: unlock, matches for the current tab (fill / copy user / copy pass / copy TOTP), search
  all, generator.
- Keyboard shortcut `Ctrl+Shift+L` fills the best match.
- Insecure pages: a match marked `insecure` shows "Not secure" in the field's panel and the
  popup; filling it (or copying its password) needs a second, real click on "Fill anyway" in the
  popup, and only then does the background send `allow_insecure`. The page's panel only points
  there: a plain http page may have been written by whoever would read the password. Nothing is
  offered for saving, or compared, for an insecure match.
- Fill only into the top frame or same-registrable-domain frames; the URL passed to
  `raypass.fill` is the frame's URL as seen by the background (`sender.url`), never from the page.
- `raypass-native install` writes the host manifests for Chrome, Chromium, Brave, Edge, Firefox
  on Linux, macOS (and prints the registry command on Windows).

## Android (`android/`)

An external Sol app (Sol's android/README.md "For Android developers"): its own APK
`app.raypass`, registered with Sol through `app.sol.action.CONNECT` as app id `raypass` with
scopes `feeds`. It reads and writes the same `keys` and `vault` feeds through Sol's loopback API
with its token, and does the crypto above itself in Java (`javax.crypto`, no third-party code).

- Unlock screen (master password; optional biometric unlock: the vault key wrapped by an Android
  Keystore key that requires user authentication, `BiometricPrompt`), vault list with search,
  item detail with copy and TOTP, add/edit for every type, generator, lock.
- `AutofillService`: fills logins into apps (match `androidapp://<package>` or the web domain
  that the autofill structure reports for known browsers; any other app could claim any
  domain), offers to save new logins (`SaveInfo`).
- **Picking a login.** Every request with a username or password field also gets a "Search
  Raypass" dataset ("Unlock Raypass" when locked: unlock first). Its authentication intent opens
  a picker listing the logins, suggestions first: the login filled here a moment ago, logins
  matching the URL, logins for the domain a curated table names for the app
  (`core/AppDomains.java`, e.g. `com.twitter.android` → `x.com`, equivalent domains included),
  logins whose name or URL holds a word of the package name; then "Show all logins" and a search
  over every login. The tapped login fills at once (`EXTRA_AUTHENTICATION_RESULT`). "Remember for
  <app>" (a checkbox, on by default) appends `androidapp://<package>` (or the page's origin in a
  browser) to that login's `urls`, an ordinary vault update, so the next fill there is an
  automatic match on every device. The app→domain table never fills by itself: official signing
  certificates are not pinned, and a sideloaded app can take an official package name, so the
  link from an app to a login is always the person's explicit choice.
- **Multi-step sign-ins** (username on one screen, password on the next): a username-only
  screen gets datasets that fill just the username. A password-only screen in the same app or
  page within 5 minutes of a fill (from the dropdown, seen through the fill event history, or
  from the picker) lists that login first. A username-only screen sets `FLAG_DELAY_SAVE` (API
  29+) and carries its username field in the response's client state, so the password screen's
  `SaveInfo` includes it and "Save to Raypass?" offers user and password together.
- Presentations are plain `RemoteViews` in the autofill dropdown, which works with every
  keyboard. No inline (keyboard strip) suggestions: they need a `Slice` in the private format
  androidx's `InlineSuggestionUi` writes, which this build cannot use (no AndroidX).
- **Browsers and insecure pages.** A browser is believed about the page only when its package and
  signing certificate are both in `core/BrowserCerts.java`; any other browser gets the picker
  alone, with no site matches and no "Remember". A login saved for `https` is not offered on a
  plain `http` page, and picking it there asks first. Android 8 has no `getWebScheme`: the page is
  taken as `https` there. A page with any other scheme has no site.
- Clipboard: copies are marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`) and cleared.
- `FLAG_SECURE` on every window that may show a secret.
- Built with no Gradle, like Sol's own APK (`android/build.sh`: javac, d8, aapt2, apksigner).

## Layout

```
app.json                 manifest
raypass.go …             package raypass: the app (actions, sync, lock state, serve)
vault/                   crypto, keyring, item model, CRDT fold (stdlib + sol/sdk crdt)
totp/                    RFC 4226/6238, otpauth URIs, Steam
gen/                     generator + EFF wordlist
port/                    import / export formats
urlmatch/                URL normalization and matching
ui/                      web UI
cmd/raypass/             the app binary (sol.FromEnv)
cmd/raypass-dev/         the UI against memsol, no daemon
cmd/raypass-native/      native messaging host
cmd/browsertest/         runs */test/index.html in headless Chromium
extension/               the browser extension
android/                 the Android app
testdata/vectors.json    crypto test vectors shared by Go and Java tests
```

## Nostr signer review plan

This review branch has two explicit APV exceptions to AGENTS.md. Use an isolated PR and
pinned cryptography packages. Preserve the existing runtime, feeds and vault format.

1. Local human only (Self, same device and person, no Agent). Require the current master
   password for changes, backup and each approval. Store each independent identity under
   s.nk.<base64url x-only pubkey> as an additional AES-GCM envelope bound to its public
   key inside the encrypted batch. No generic item, wallet, ordinary export or autofill path.
   Restore a dedicated encrypted backup only. Never restore permissions.
2. A client may queue one bounded immutable operation. Trust only browser sender metadata
   for a top HTTPS document, Binder or Activity package plus signing certificate for Android,
   or a verified 24133 author with a one-use pairing secret and separate transport key.
   Every site (even after XSS) and relay is hostile. Never trust requested permissions,
   client labels, relay URLs in events, callbacks, or page claims. Show the exact request in
   owner UI. Allow public key and reviewed public kinds below, with limited Android exceptions. No AUTH (22242), wallet, arbitrary hash,
   private key, DM decryption or unknown operations. Never auto-approve on the provider.
3. Invalidate pending work at lock, timeout, cancellation and revoke. Recheck after user
   interaction. Persist per-principal blocks in encrypted settings, independent of local
   sessions. Offline devices cannot see a revoke before sync. Logout ends a connection.
   No local revoke can withdraw signatures, copied keys, or historical data.
4. NIP-05 changes the domain's names entry to the new lowercase hex pubkey. Update profile
   metadata separately. Followers must verify and follow the new key independently.
   Root attestation (nostr-protocol/nips#116) and alternative discovery (#2405) are proposals.
   Neither supplies general rotation of existing public-key identities.

Sources reviewed (ideas only, no client source copied)
- nostr-protocol/nips d3918715, 01/05/07/44/46/55
- fiatjaf/nos2x 014493f9 extension/content-script.js and background.js, provider bridge.
  Derive origin again in the background and never reuse a site-wide sign grant.
- greenart7c3/Amber 08f6cd37 SignerProvider.kt and BunkerPermissionLookupTest.kt,
  Binder caller attribution and relay-specific AUTH. Deny AUTH entirely here.
- vitorpamplona/amethyst 9a17e6b9 AndroidLoggedInEffects.kt, foreground result launcher
  dispatches to Quartz. Preserve request IDs and prefer interactive results.

### Review build and limitations

Open Settings → Nostr in an unlocked vault. Create generates a new independent key.
Back up each key separately and store the passphrase separately from the file. The dedicated
file uses the existing authenticated export wrapper over the bytes of "solcrypt/nostr/v1",
one zero byte and the 32-byte scalar. It cannot be restored by ordinary item import.
The inner identity value is standard base64 of nonce (12 bytes) followed by AES-GCM output
using vk and AAD "solcrypt/nostr/v1/" plus lowercase hex pubkey. Blocks use s.nb. followed
by unpadded base64url SHA-256 of the full client identifier. Blocks have no automatic expiry
or unblocking action in this build. Revoke again on an independently restored vault.

- NIP-07 uses window.nostr.getPublicKey and signEvent. The installed extension opens a focused
  review window. A top-frame port bound to the browser document ID and outstanding
  request allows same-document history changes. Page hide, port loss, replacement
  or origin change cancels review. Without a document ID, navigation remains
  fail-closed. Provider detection is advisory only. The latest public-key and overall diagnostics each store
  a fixed outcome, tab ID and timestamp in extension session storage.
  Legacy clients use Settings → Nostr → Review. A pending request expires in 60 seconds. An OS administrator can
  invoke the native request action directly with arbitrary claimed metadata. Browser origin
  attribution relies on a trustworthy local host, browser and extension. No signer API
  can establish the human intent of scripts on an XSS-compromised origin.
- NIP-55 supports interactive Activity results. There is no background ContentProvider.
  No saved permission, staged file or URL callback. Client code must fall back to intents.
  Quartz 740df89a NostrSignerExternal.kt, SignRequest.kt, LoginResponse.kt and SignResponse.kt
  use a hex public key, unsigned Event with id and empty sig, and verify the returned event.
  Android uses package plus SHA-256 of the single PackageManager certificate. Test package
  visibility, signer history and URI handling on physical phones before release.
- NIP-46 on the desktop uses one transport key and one paired client for up to ten minutes. The owner
  explicitly starts the connection to wss://relay.nip46.com. This reveals network metadata
  to the relay. Give the private link only to the intended app. Never post it. Check the
  client key in Review before accepting connect. This grants get_public_key only.
  ping, switch_relays and logout are supported. All note signatures need fresh approval.
  Stop disconnects, Block also persists a refusal. Other RPCs fail closed. Pairing links
  are shown before the relay confirms connectivity. Reopen Review to check the session.
- Request ID replay memory is bounded and volatile. After a process restart the relay key
  is gone and every interactive request needs fresh consent. Re-prompting for identical
  content with a new ID remains possible. Never approve an unexpected request.
  Approval release and revocation are serialized locally. A reply already passed to a
  transport cannot be recalled. No claim of instant revocation across disconnected devices.
- Allow public profiles and notes (0 and 1). Interactive browser and Android signers also review reactions (7), event comments (1111) and replaceable articles (30023). Limit nonempty content up to 4096 UTF-8 bytes, 32 tags,
  8 nonempty strings per tag and bounded clock skew. No message crypto API (since then: order
  messages, on Android only, see Website sign-in), delegated
  signing, external identity claims, zap or wallet methods, relay authentication or secret export.
  Test fresh clients with dummy identities. Do not deploy to a live vault.

### Dependency provenance

Go modules are pinned in go.mod and go.sum. Only btcec/v2 and its BIP340 Schnorr API,
btcutil/bech32, coder/websocket, and go-nostr/nip44 are imported directly. Reviewed the
API use, size, nonce and decoding paths, not a cryptographic audit. NIP-44 v2 is used
for transport only. Its Go API requires a hex transport secret string which cannot be
zeroed deterministically. The session signing scalar is cleared on exit. Inspect dependency
versions, artifact provenance, release notices and memory lifetime before approval.

Android and JVM tests use the pure Java Bouncy Castle lightweight API from
org.bouncycastle:bcprov-jdk15to18:1.87 (MIT, SHA-256 in android/secp.sh). This replaces
ACINQ JNI to preserve the pure Java release gate. No provider registration or changes
to the vault's JCA providers. ECKeyPairGenerator uses SecureRandom, ECPrivateKeyParameters
validates scalars, and FixedPointCombMultiplier derives the x-only key as in BC's signer.
BIP340Signer uses fresh auxiliary randomness and verifies the result before returning it.
Destroy the BC private parameters and wipe byte buffers. JVM BigInteger copies cannot
be reliably wiped. Upstream review follow-up bcgit/bc-java@cabbe36 and revisions
d9cfcb0 and a219442 were checked against the r1rv87 source. No independent audit claimed.
Java implements the fixed npub wire encoding per BIP-173. Go and Java verify
testdata/nostr.json, derived from public BIP340 vector 0 and synthetic AES-GCM inputs.
The NIP-44 test uses the first v2 valid encryption vector from go-nostr's nip44_test.go.
Dependency notices are in design/licenses/nostr.txt. No upstream app code was vendored.
testdata/bip340.csv contains the first seven fields of all 19 bitcoin/bips
bip-0340/test-vectors.csv cases at 200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb
(CC0-1.0 option). Java runs all cases. Go repeats all four signing fixtures with
32-byte messages. Fixed auxiliary randomness is only used in tests.

## Website sign-in on Android (NIP-46, `nostrconnect://`)

Built and released December 24, 2026. APV wanted SolCrypt to work where a
website offers "sign in with your signer app": first of all Freeman Market (`apv022/freemanmarket`), on a
Pixel in Vanadium. A browser can't use NIP-55, which is for apps and stays closed to browsers. The
website instead opens a `nostrconnect://` link and then talks to the signer through relays (NIP-46).

**Pairing.** `RemoteActivity` opens from the link, and any page or app can send one, so a link only leads
to a question. The name and address in it are shown as a claim. A yes binds the pairing to the link's
client key, its one-use secret and one identity. `RemoteLink` takes one to four relays, `wss://` host names
only: no ports, addresses or user info. Permissions asked for in the link are ignored. SolCrypt speaks
with a key made for that pairing, never with the identity's. At most 8 pairings, each for 30 days at most.

**Requests.** `RemoteSession` holds the rules and has no Android in it. A request counts if the paired key
signed and encrypted it, it is at most two minutes old, and neither its event nor its id was seen before.
At most 32 wait at once, each for 170 seconds. Each one is answered by a person, under the approval mode
they chose (one tap while unlocked, biometric, or password), on a screen drawn under the current unlock:

| Asked for | What happens |
| --- | --- |
| public key, ping, relay switch, logout | answered, they were part of the yes |
| listing (30402), counter code (20402), delete a listing (5), photo upload (24242), review (31555), report (1984), profile (0), note (1) | shown in words by `Market`, signed on a yes |
| send a private message | only a message about an order. Shown whole. See below |
| read a private message | only a message about an order. Shown before the website gets it |
| relay login (22242), relay and follow lists, drafts, NIP-04, anything else | refused, nobody is asked |

`Market` checks a request before it is shown and turns every part of it into words. What it has no words
for is listed as "Also says". Text with hidden or reordering characters is refused in what gets signed
and marked in what is only shown. A listing says title, price, stock, area, shipping and terms. A
counter code says the amount in the Lightning invoice, read from the invoice itself, and that SolCrypt
can't tell whose wallet it is. An upload names one file's hash, its servers and an end within the hour.

**Sending.** One private message takes a website three calls: encrypt it, sign the envelope (kind 13), and
the same again for the sender's own copy. One question covers them, because SolCrypt encrypts the text
it showed, and signs an envelope only around a ciphertext it made from it. Any other envelope is refused:
nobody could say what's inside.

**Reading.** The caller is untrusted and says who wrote a ciphertext, which is why decryption was ruled out
before. Here SolCrypt opens the message itself, both layers. It checks the envelope's signature and that
its signer wrote the message inside, and answers `not an order` unless the message is part of an order (kind
16 or 17 with an order or sale, or kind 14 on an order's subject). So a website never sees the rest of the
inbox, not even as a question. Several order messages can be allowed at once, with all of them on the screen.

**Staying connected.** The website asks while the browser is in front, and Android freezes apps behind it. So
`RemoteService`, a foreground service with its own notification and a **Stop for now** button, keeps the relay
connections. It stops by itself 30 minutes after sign-in, or 4 hours after the last request. A request shows
a notification with the website's name and no detail, since it can appear on a locked screen. Answers are
sent again after 3 and 10 seconds as new events, for a browser that was still waking up.

**Locking.** The pairing outlives a lock, so that a request can ask for the unlock. Requests wait unread. The
lock wipes opened messages and half-finished approvals. An approval drawn before a lock is worth nothing after.

**What this changes in the rules above.** Reviewed for this feature only, on Android only:

- *"No pairing material is persisted."* A pairing is now kept in `files/websites.json`, encrypted under the vault
  key, so signing in isn't needed after every restart. It never enters the synced vault or a backup.
- *"Invalidate pending work at lock."* Still so for anything opened or approved. An unread request stays.
- *"No message crypto API", "DM decryption"* refused. Orders only, as above. NIP-55 still refuses. NIP-07 does the same as here since v0.3.17.
- *NIP-46 signs kinds 0 and 1 only, for ten minutes, on one relay.* Still so on the desktop.
- Android had no service running outside a screen. It now has this one, only while a website is connected.

**What it can't do.** It can't check the website's name. A person who approves a false listing or code has
approved it. The website keeps what it was shown. The relays see that two keys talk, when and how much. A
relay that wants a login (NIP-42) can't be used. A listing with a photo inside it (Freeman does this only when
no picture server answers) may be too big for a relay to carry to SolCrypt.

The NIP-44 vectors in `testdata/nip44.json` are the ones go-nostr v0.52.3 tests with (MIT). `Nip44.java` and
`RelaySocket.java` are written for this, on Bouncy Castle and the platform's TLS. No other code was imported.

## Linux unpacked extension updates

Trust starts with the owner installing the verified SolCrypt app through Sol. The
installed executable contains its own version- and ID-checked extension. A fresh
native messaging process uses that immutable payload. It accepts no URL, archive,
path, hash, registration request or Sol action. SHA-256 checks consistency within
that trust boundary. The manifest public key fixes the ID and does not sign a CRX.
The updater cannot protect against replacement of the trusted app, malicious local
software running as the owner, or compromise of the desktop or browser.

A local terminal confirms browser-setup once. It registers app.solcrypt.update for
one allowed extension origin without changing the vault host. Options alone calls
this separate host directly. A trusted click, active top-level page, managed receipt,
running version and desktop confirmation are required for updates. The host cannot
infer a browser gesture from argv. It asks separately via Zenity or KDialog. No
vault credentials, network, content-script RPC, Sol action or agent permission.
The version check refuses downgrades. A directory lock serializes operations. A
private stage is checked against embedded bytes before Linux renameat2 exchange
(using the already pinned x/sys). Prior trees remain private rollback copies.
Rollback is a separate explicit terminal operation. Neither operation can undo
browser storage changes. Unsupported filesystems and altered trees fail closed.

Amethyst (9a17e6b) declares a BROWSABLE nostrsigner query. Quartz (740df89)
queries VIEW and sends a for-result VIEW without BROWSABLE. Declare the category
for visibility only. Reject actual BROWSABLE requests, callbacks and unbound
callers. Never grant the requested permission list. Login returns hex and the
package, signing returns the signature and event, rejection returns rejected.
New Nostr identity is a shortcut, never an ordinary item type. Public identity
and an optional separate encrypted recovery copy are shown after creation.

Amethyst v1.22.2 (7b03c76) obtains both signatures before sending metadata.
On Android only, a successful profile approval can be followed within 15 seconds
by a separate review of kind 10011 with empty content and either no tags or only the literal ["client","Amethyst"] tag. Bind the
next valid signing request to the same Amethyst package and certificate, public key and unlock
epoch. Require fresh approval, warning that publishing can clear all existing
social proofs. Never sign populated claims. The desktop signer has no exception.

### Local Settings extension preparation

The signed desktop package is the trust root. A cookie-free POST on the exact
SolCrypt localhost origin relies on Sol's same-OS-user gate. Reject peer
origins, cookies, missing browser metadata and cross-origin requests. The
resulting short-lived ticket binds the action to the current unlock epoch.
Require local owner and device, fresh master-password verification and a
separate default-cancel desktop dialog. Neither the action nor a page supplies
a path, executable, URL, archive or version. The existing local helper checks
Sol status before registering. Keep daemon tokens out of child environments.
The desktop and installed app must be trusted. A compromised OS user is out
of scope. Browser installation and reload remain browser-controlled.

### Nostr entries in the vault

The owner-only identities operation projects just npub and hex from the existing
signer index. Android reads the same encrypted settings through Vault.nostrKeys.
These rows have no item ID, edit, trash, history, autofill or generic export route.
The dedicated detail uses the existing passphrase-protected backup flow. Lock
clears list state and closes the detail. No raw private key or nsec copy action.

The signed Linux app-only channel does not install a sibling helper. In this layout
Settings registers a fixed owner-private alias under ~/.config/solcrypt to the
installed executable after consent. Only this exact invocation and fixed extension
origin dispatch the existing allowlisted native host. The direct app path continues
to serve the distinct update protocol. Reject changed links. No code is downloaded,
compiled or copied into the vault, and the alias tracks installed app upgrades.

### Per-request Android presence

The private identity detail offers a device and keyring scoped opt-in independent
of biometric unlock. Password reauthentication precedes Keystore key generation.
API 30+ only. An HMAC key requires strong authentication on each use, with
invalidation on enrollment. It never wraps vault data. Each approval button
creates a new operation over a random challenge and the reviewed client, request,
selected public key, keyring, session epoch and deadline. The matching CryptoObject
must complete the operation. No proof or password is saved. System UI may return
focus slightly after success. Only that same resumed screen can consume the result
once, within two seconds and the original minute. Recheck session, lock, caller,
block and key membership. Pause during approval, obscured input, replacement,
cancellation or expiry drops the operation. Lockout or invalidation requires
password authentication. The independent kind 10011 review is still mandatory.
The optional lud16 profile field accepts a conservative ASCII mailbox and DNS
name. Do not resolve it, pay it or interpret it as wallet authority.

Desktop preflight checks only fixed system dialog executables behind the existing
local owner gate. It issues no ticket. Recheck availability when issuing a ticket.
KDialog requires choosing Approve once and OK. Zenity defaults to cancellation.
Only predefined failure stages cross the desktop boundary.

### Browser signing window

For an active HTTPS top frame, the background sends a popup request through
the existing native channel. The same replay, payload, session, blocking and
single-pending checks run before a window opens. Only the trusted background
receives the random one-use token. A separate solcrypt.nostr_decision action
accepts a verified approval or denial for that ticket and device. The
general owner action stays off the native host. A fixed extension page binds
its port to the new tab and window, displays the validated operation and
candidate identities, and sends a decision only on explicit user interaction.
Close, timeout, navigation and port loss discard results. Limits are kept
in browser session storage (see Several requests in a row). Neither website messages nor generic extension
RPC may select the privileged decision action. Legacy clients can still use
the original blocking request with manual review.

### Android photo authorization

Amethyst v1.22.2 (7b03c76f) NewUserMetadataViewModel calls
uploadToDefaultServerWithMetadata. AndroidMediaUploader selects upload or
media. BlossomUploader signs before sending. The ordinary path intentionally
omits server scope. SolCrypt displays the risk of reuse on arbitrary servers,
the SHA-256 of the original, size, expiry, operation and client description.
An upload is a separate authorization from profile replacement. Kind 24242
requires one digest, one positive size up to 20 MiB and a lifetime up to one
hour. Reject extra capabilities, duplicate tags, mirroring without size, and
generic HTTP authentication. The signer has no copy of the media to inspect.
No upstream code was copied into these changes.


### Interactive signer choices

Reviewed [Amber at db6bce79](https://github.com/greenart7c3/Amber/tree/db6bce797535c958887f89270df46658807e407f)
(MIT, copyright 2023 greenart7c3), including PermissionDecision.kt, IntentPermissionLookup.kt,
ApplicationPermissionsEntity.kt, EditPermission.kt and IntentUtils.kt. SolCrypt implements
the behavior independently. No Amber source, strings, assets or libraries were imported.
Amber distinguishes app, account, event kind, NIP, encryption direction and relay.
It can remember either decision with several expiry options. Its foreground refusal
returns RESULT_OK with rejected and the request ID. Quartz routes the response by ID
and has a 30-second default foreground timeout. A client may stop waiting first.

A verified browser origin or Android package and signer certificate scopes each choice
to the public-key operation or one event kind. A positive choice only selects the
preferred identity. Each signature requires a new foreground decision. A temporary
negative choice denies that scope for all identities. Reset, lock, restart and ten-minute
expiry return to asking. A reset cancels the matching browser ticket and invalidates
outstanding Android decisions. Active choices are visible on the local device. No
event log, synced grants, new vault fields or change to permanent blocks. No blanket
trust mode, background provider, relay authority or decryption. Login permissions are
advisory only. Public article publication can supersede the same identifier. Reactions
require one event and author reference. Comments support event roots and parents.
NIP-46 and legacy callers retain the previous kind limits.


### Signed Linux helper migration and automatic refresh

An exact, standard single-ID SolCrypt manifest pointing at another standalone
solcrypt-native binary may coexist with app.solcrypt.channel. Setup verifies the
same local configuration, never executes the old target and leaves its files
intact. A trusted Options click verifies the managed receipt against the update
host and pings the new alias for an exact version before selecting the parallel
host. No fallback sends a failed request or a password to another host.

With neither KDialog nor Zenity the signed app opens a script-free local review
using the system xdg-open. Only the local owner can read the temporary 0600
document in its private directory. The decision requires its random one-use
token and an explicit document navigation to the exact loopback listener.
The token is absent from arguments and URLs. The listener and file expire with
the operation. The browser, OS account, desktop handlers and local extensions
with file access must be trustworthy. A page must never request a password here.

The unchecked automatic refresh choice is part of the existing local owner
and password gate and appears in the independent desktop prompt. Consent binds
to a digest of the current private receipt. Only a daemon-launched installed
Linux app with the expected alias may advance this folder at startup. It verifies
the embedded version, hash and extension ID, the original tree and enrollment,
and uses the same locked exchange and retained rollback copy. No browser
registration changes at startup. Rollback breaks the enrollment chain. The
trust root remains Sol's signed installation. The local bundle hash alone
cannot authenticate a publisher. Activation remains under browser control.

### Public lists, reposts and identity pins

Reviewed nostr-protocol/nips d391871 (02, 18, 65), Amethyst 9a17e6b
FollowAction and Quartz 740df89 ContactListEvent, RepostEvent and
AdvertisedRelayListEvent. Independent implementation with existing signing
libraries. No source or dependencies imported. Amethyst's first follow can
use an empty legacy relay map. A follow or relay update replaces a list,
so show all entries, warn about removals and reject hidden extra payloads.
Reject an empty relay list, non-WSS hints and unknown tag types. Never
fetch a URL. Reposts require a signed kind 1 note matching author, digest
and relay reference. Reject protected notes, generic and nested reposts.

The earlier identity preference is now a restriction. Bind a pending request
to the pinned key and check at completion. Reject mismatches. Lock, reset,
expiry and caller-wide blocks still apply. A temporary denial continues to
cover all identities for that caller and operation, including requests
without a key. The new event types require foreground NIP-55 or the local
NIP-07 popup. NIP-46 limits remain unchanged.

Unlike Amber there is no silent allow. A compromised page can initiate
requests under the real origin. Neither encrypted message method proves
that ciphertext belongs to a conversation selected by the owner. Returning
plaintext to the requesting page or an Android provider can expose private
history. NIP-04 also lacks authenticated encryption. No message operations,
payment authorizations or relay authentication are enabled here.

### Delayed public login and signer failures

Compared NIP-07 and NIP-55 (d391871), nos2x 014493f (public domain),
Alby 91dba0a (MIT), Amber db6bce7 (MIT) and Primal 17de99f. No code copied.
nos2x caches the resolved public key in the page. Alby checks sender and method
before prompting or using a remembered permission. Amber distinguishes app,
account, method and signing kind. Primal races public login against three
seconds while the Nostr queue has a separate eight-second timer.

Coalesce concurrent public reads only while unsettled. The rest of this
paragraph is what extensions before v0.3.17 do. Newer ones use the permission
in Several requests in a row. A separate explicit
button authorizes up to six more disclosures of one identity within one minute.
An in-memory extension receipt binds the active tab, HTTPS origin and document.
The unlocked daemon checks the receipt, origin, identity, expiry, block, pin,
request ID and budget on every retry. No password cache. Reset, revoke or lock
invalidates the daemon permission. A same-origin script can exercise the grant
in that document. Signatures never inherit this permission. Returning a key
does not establish a successful login or relay connection.

Amethyst v1.22.2 (2dda201) AndroidMediaUploader uses unscoped Blossom upload
or media tokens, except for short scoped workspace uploads. The NIP-96 path
requests HTTP POST authorization without a payload hash. Keep it disabled.
AndroidLoggedInEffects ignores non-OK results. Quartz dispatches by request ID
and interprets rejected=true as manual denial. Return only the ID to that
client on automatic failure, with no signature, result or denial flag. Other
clients receive a non-OK signer failure per NIP-55. User cancellation remains
a correlated rejection. The AVD fixture is restricted to disposable CI, with
a loopback exception for the test media endpoint only.

Primal Web 17de99f adds a client tag in nostrAPI.ts, sends both displayName
and display_name in EditProfile.tsx, and omits the NIP-18 relay hint in
notes.tsx. Accept matching name aliases only. Client text is untrusted
metadata and grants nothing. The browser tolerates the missing relay URL
with a warning because the original signature and content are present.
A supplied hint still requires a valid secure URL.

NIP-44 (d391871, Decryption) requires validating the signed enclosing event
before decrypting. The optional NIP-07 and NIP-55 decrypt interfaces give
the signer a peer and ciphertext without that signature. In this threat
model the caller is untrusted. Alby's host-level NOSTR_DECRYPT permission
and Amber's encryption-grant lookup cannot supply that missing proof.
Keep these methods unavailable, except for order messages, which the daemon
opens itself (Several requests in a row). Do not expose encryption as half a messaging
workflow or silently fall back to deprecated NIP-04.

### Several requests in a row (NIP-07, version 2)

December 24, 2026. Replaces the cooldown of the browser signing window (one request every 2.5 seconds and eight a
minute for each website) and the six-in-a-minute repeats of the login key. The reason: a website's one action is often several requests.
Freeman Market asks who is signed in right before every signature, so v0.3.16 answered *Mark sold* with "cooldown". It
also refused the listing itself, because the desktop knew notes and nothing a shop signs. The phone has known those
since v0.3.16.

**The line** (`extension/lib/signer.js`). Requests wait and each gets its own question, one at a time, in the same window
while they follow each other. The same request twice from one page is one question with one answer. A request belongs
to one document in one tab: leaving the page, closing the tab or changing the origin ends it, and an answer goes to that
document only. Only the tab in front is served. One no ends everything that page has waiting.

| Limit | |
| --- | --- |
| Waiting, for one page | 16, for 150 seconds at most |
| A question | 60 seconds, then it counts as a no |
| Windows, for one website | 40 a minute |
| Noes with no yes between them | 3 in two minutes, then the website has to wait them out |
| After a no | 1.5 seconds before the next question |
| Requests that need no question | 30 at once, then 2 a second. Slowed down, not refused |

These live in the extension and only save the person from being pestered. What may be signed is decided by the daemon.

**What the daemon decides** (`nostr_browser.go`). `solcrypt.nostr_request` with `v: 2` answers at once or returns the one
pending ticket, with the operation in plain words (`Review`) for a shop's kinds. `nostr_market.go` is
`android/src/app/solcrypt/core/Market.java` in Go. `testdata/market.json` holds 117 requests with what Java makes of each, and
both sides are tested against it, so a change to one without the other fails. New for the desktop: 30402, 5, 20402,
24242, 31555, 1984, and private messages about orders (NIP-44 inside NIP-59). Everything else is refused without a window.

**What can be remembered.** Three things, each for one website and one identity, in the daemon's memory only:

| Permission | How it's given | How long | What it does |
| --- | --- | --- | --- |
| `share public key` | **Share and remember** instead of **Share once** | 8 hours | The website may read the same public key again |
| `read order messages` | A box in the question about an order message | 1 hour | It may open messages that are part of an order to that identity. No others |
| Identity pin | A box in the question about a signature | 10 minutes | Only that identity is offered. It still asks every time |

Each ends sooner when the vault locks, the website is blocked, SolCrypt restarts, or with **Settings → Nostr → Review → Reset
to ask**. Requests from a website never put off the automatic lock. Nothing that gets published is ever signed without a
question. Sending an order message is one approval for its three parts: the text for the recipient, its signed envelope
and the sender's own copy, once each, within ten minutes.

The proof of a managed installation covers which of these was chosen (`once`, `pin`, `share` or `read`), so a decision can't be turned into
a wider one on the way. Private messages work only for a website that was allowed to remember the public key. Without that rule it
could find out whose vault this is by trying keys.

The earlier objection to message methods stands: a page can hand over any ciphertext. So the daemon opens the message
itself, checks who signed the envelope, and gives it to the page only if it's about an order. The page is told
"not an order" for everything else. What it can learn from that is whether a message somebody sent to this identity is about an order.

**Words for the page.** `denied`, `expired`, `unsupported`, `not_an_order`, `busy`, `away`, `unavailable`. That the vault is
locked, or that this identity isn't in it, is only ever `unavailable`. The toolbar button says the real reason.

**Mixed versions.** The extension and the app update separately. An older extension gets the older protocol and is refused what its window
can't show. A newer extension on an older app signs in and signs notes. A Chromium that is started on a replaced
extension folder keeps running the service worker it stored under the same address, with the new pages around it. So the
packed manifest names its worker after the version (`internal/browserzip`), and it takes over at once.

**Tests in a real browser**, all with throwaway identities and an own relay: `scripts/browser/market.mjs` (Freeman's page),
`pages.mjs` (any website: many at once, twice the same, noes, leaving, locking, clicks that aren't a person's),
`upgrade.mjs` (from the signed v0.3.16, and both mixed versions). `.github/workflows/browser-signing.yml` runs them.

### Unlocked foreground approvals

The unlocked vault accepts one explicit decision in the managed Linux
extension. A raw action ticket is insufficient. The extension background
uses Web Crypto HMAC-SHA256 with the private installation receipt over a
domain-separated single-use ticket, selected hex identity, pin choice and
optional retry receipt. Fields have fixed alphabets without the delimiter.
Only the bound extension window sends that decision on a focused trusted
click. The daemon checks local human and device, verifies the proof against
the exact installed bundle, then rechecks session, pending event, identity,
expiry and revocation under the lock. Neither receipt nor proof reaches the
site. The receipt is restricted to the owner and is not web accessible.
This depends on the integrity of the local OS account and browser. Code
running as that user can read owner files. This is no hardware attestation.
A signed-in user can select the additional password prompt in Options.
Other copies use password review. Web management operations are unchanged.

Android checks the package certificate, activity focus and resumed state,
request generation, deadline and unlocked vault at completion. The existing
biometric preference takes precedence. Invalidation switches to password
mode. Reauthentication is needed to change the mode, create or back up an
identity or block an app. No saved master password or new vault field.

### 0.3.15 acceptance record

PR #12 run 51515958908, job 159208217506 used the live Primal static client
in installed Brave. A digest-pinned 0.3.13 upgrade, old registration and
side-by-side signed helper were exercised before reopening the adopted
profile. Login after 11.5 seconds, a matching visible nprofile on reload,
one-click confirmation, composer signature and explicit denial passed.
The in-process socket acknowledged protocol setup and returned an empty
relay-hint result. No relay or public API connection. Kind 30078 requests
remained refused. Set SOLCRYPT_PRIMAL_SMOKE=1 in the isolated browser CI
environment to repeat. The ordinary offline run tests lock during review.

The unmodified Amethyst v1.22.2 APK used test-only upload and relay
preferences on a disposable AVD. The profile editor replaces the loopback
HTTP URL with an HTTPS alias of the same uploaded hash. The separate
reader uses a temporary trust root for that alias only and verifies the
signed profile and bytes. No device trust settings changed. No physical
GrapheneOS, live server or full encrypted message interoperability claim.
