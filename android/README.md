# SolCrypt for Android

The Android app of SolCrypt (`app.solcrypt`): an external Sol app that keeps your vault in your
Sol feeds `keys` and `vault`, encrypted on the phone (design/DESIGN.md "Crypto", byte for byte
the same as the Go app; checked against `testdata/vectors.json`). It is built with the Android
framework and `javax.crypto` only: no Gradle, no AndroidX, no third-party code.

## What it does

- **Connect** to Sol once (`app.sol.action.CONNECT`, pinned to Sol's package `app.sol` so no
  other app can answer it; app id `solcrypt`, scope `feeds`); the token and API address stay in the
  app's private storage, excluded from backups and device-to-device transfer. Handles Sol missing, denied, not set up, and
  a revoked token (401: connect again).
- **Sync** with Sol's loopback API: `GET /v1/whoami`, read `<person>/raypass/keys` and `…/vault`
  from the cached position, `POST /v1/feeds/{feed}/append`, and the events stream
  (`/v1/events`, resumed with `Last-Event-ID`; reconnects with backoff, and treats 80 s without
  Sol's 25 s heartbeat as a dead connection; never polls). Catch-up reads restart below any gap
  in the cached positions, and the cache is read afresh if Sol itself is reinstalled. Every
  entry is cached as ciphertext in `files/feeds/`, so the app opens and unlocks offline; writes
  made offline wait in an outbox and are appended in order.
- **Vault**: create (only after the `keys` feed was read, so a phone never starts a second
  vault), unlock (PBKDF2-SHA256, 600 000 rounds; throttled after 5 failures), optional
  biometric unlock (the vault key wrapped by an Android Keystore key that needs a strong
  biometric for each use), change master password, lock, auto-lock after `s.auto_lock` minutes
  (counted in real time, deep sleep included). Locking wipes the key and every decrypted value
  and closes every screen that showed one, in the background too.
- **Items**: list with search and filters (favourites, logins, notes, cards, identities,
  wallets, trash), detail with copy (marked sensitive, cleared after `s.clip_clear` seconds),
  show/hide, live TOTP (RFC 6238, SHA1/256/512, Steam), password history; add/edit every type
  with custom fields; trash, restore, delete forever. `FLAG_SECURE` on every window.
- **Generator**: characters or EFF words (`../gen/wordlist.txt`, the EFF large list, packed as `res/raw/wordlist`),
  entropy computed like the Go app.
- **Autofill** (`RaypassAutofillService`): finds username/password/one-time-code fields from
  autofill hints, HTML attributes, input types and id/hint words; offers logins matching
  `androidapp://<package>`, or the web domain reported by a known browser, known by its package
  and signing certificate (`core/BrowserCerts.java`) (URL rules, the
  suffix list `../urlmatch/suffixes.txt` and the equivalent domains `../urlmatch/equivalent.txt`,
  e.g. x.com and twitter.com, shared with the Go app) (any other app could claim any domain, so
  only browsers are believed). In a browser only the fields of the focused frame are filled,
  under that frame's domain, so a cross-site iframe never gets the page's login. A login saved for
  https is not offered on a plain http page; picking it there from the search asks first. In a
  browser SolCrypt doesn't know, only the search is offered and nothing is remembered. A one-time-code
  field gets the item's TOTP code, computed when you pick it.
- **Search SolCrypt**: every login screen also gets a "Search SolCrypt" entry ("Unlock SolCrypt"
  when locked), which opens a picker of your logins, the likely ones first (a curated table of
  well-known apps, e.g. X → x.com, and the words of the app's package name; these only order the
  list, they never fill on their own). Tap one and it fills. "Remember for <app>" (on by
  default) adds `androidapp://<package>` to that login, so next time the app matches by itself,
  on every device.
- **Multi-step sign-ins** (X: username first, password on the next screen): the username
  screen fills just the username; the password screen lists the login you just used first; and
  "Save to SolCrypt?" waits for the password screen and saves both (Android 10+).
- Saves new or changed logins (same user and domain updates the password and keeps the old one
  in history). SolCrypt's own windows are excluded from other autofill services.

## Build

```sh
android/toolchain.sh   # once: android.jar (API 34) + dx into ~/solcrypt-mobile/.toolchain, checks tools
android/build.sh       # build/solcrypt.apk, signed with a debug key kept in the toolchain directory
android/test.sh        # the pure-Java tests on the JDK (no device)
```

The APK and JVM tests fetch the SHA-256 pinned Java 8 Bouncy Castle 1.87 JAR
from Maven Central via `secp.sh` for Nostr signing. No native binaries are needed.
The APK build requires `aapt` to check the finished package for native code.

The toolchain needs no Android SDK manager: `android.jar` is Robolectric's `android-all` for
API 34 from Maven Central (all framework classes and the framework `resources.arsc`, which
`aapt2 link` accepts), the dexer is D8 if you put an `r8.jar` in the toolchain directory, else
`dx` (Maven Central, `com.jakewharton.android.repackaged:dalvik-dx`), and `aapt2`, `zipalign`
and `apksigner` come from the Debian/Ubuntu packages `aapt zipalign apksigner`. Because `dx`
cannot desugar lambdas (ART has no LambdaMetafactory), the code uses anonymous classes and
`build.sh` refuses any `invokedynamic`. A release build: `RELEASE=1` with `RAYPASS_KEYSTORE`,
`RAYPASS_KEY_ALIAS` and `RAYPASS_KEYSTORE_PASS` in the environment (never argv).

Code layout: `src/app/solcrypt/core/` is pure Java (no `android.*`; `test.sh` refuses it): JSON,
crypto, keyring, entries, CRDT map and HLC, item model, TOTP, URL matching, autofill field
heuristics, generator, session. `src/app/solcrypt/` is the Android side. `test/` is a tiny
`main()` test runner (JUnit would be a third-party library).

### Autofill presentation regression

After building with the SDK and D8, run `android/test-autofill.sh emulator-5554`
with the serial of a disposable Android 15 emulator. Set `TC` to the same
toolchain directory containing `android.jar` and `r8.jar`. The script loads
the built APK and a small test in the emulator shell. It does not install
the APK, switch services or open a vault. It checks the dropdown layout
against Android's RemoteViews filter after a parcel round trip. A physical
sign-in test is still needed to verify request delivery and selection.

## Install and connect

1. Install Sol on the phone and set it up.
2. `adb install -r android/build/solcrypt.apk`
3. Open SolCrypt, tap **Connect to Sol**, and allow it in Sol.
4. SolCrypt reads your keys from Sol. If you already have a vault (on your laptop, say), unlock it
   with your master password; otherwise create one.

## Use it for autofill

Settings → Passwords & accounts (or System → Languages & input → Autofill service, depending on
the Android version) → Autofill service → **SolCrypt**. SolCrypt's own Settings screen has a
**Use SolCrypt for autofill** button that opens that page. Biometric unlock is in the same
Settings screen, once the vault is unlocked.

## Troubleshooting autofill

- **No SolCrypt entry at all.** SolCrypt must be *the* autofill service: Settings → Passwords &
  accounts (on newer versions: Passwords, passkeys & accounts, or Passwords, passkeys &
  autofill) → Autofill service (or "Preferred service") → **SolCrypt**, and turn Google's off
  (Android 14+ also lists "additional" providers; make SolCrypt the preferred one). On Samsung: Settings →
  General management → Passwords and autofill → Autofill service → SolCrypt (and turn off
  Samsung Pass for autofill if it is on).
- **An app shows only "Search SolCrypt".** The app has no login linked to it yet (a login
  imported from another manager has the site's web address, e.g. x.com, not the app). Tap
  **Search SolCrypt**, pick the login, keep **Remember for <app>** ticked: from then on that app
  is matched automatically, on every device.
- **Chrome fills nothing.** Chrome 131+ uses its own autofill unless told otherwise: Chrome →
  Settings → Autofill services → **Autofill using another service**, then restart Chrome.
  Firefox and most other browsers use Android's autofill directly.
- **Nothing happens when tapping an entry / "Unlock SolCrypt" fails.** SolCrypt needs Sol
  installed and set up, and SolCrypt connected to it (open SolCrypt: it says so if it is not).
  Your vault is read from the cache on the phone, so unlocking works offline once it has synced.
- **Where to look.** Focus a sign-in field and look for Android’s dropdown
  under the field. SolCrypt does not request inline keyboard suggestions.
  Even without a linked login, a recognized username or password field should
  offer **Search SolCrypt** or, for a locked vault, **Unlock SolCrypt**.
- **A sign-in over two screens** (username, then password): the username screen offers just the
  username; the password screen then lists the same login first. If you typed the username
  yourself, "Save to SolCrypt?" appears after the password screen with both.

## Sign in to a website with your Nostr identity

Not in a release yet. The website needs a "signer app" button that opens a `nostrconnect://` link. Freeman Market has one.

1. On the website, tap it. SolCrypt opens and says who asks. Unlock, then **Sign in**.
2. Allow notifications. That's how SolCrypt tells you the website is waiting.
3. Go back and use the website. When it needs you, tap the notification, read, and tap **Approve** or **No**.

A small "Listening for" notification stays while it's connected. **Stop for now** in it ends the listening. Opening SolCrypt starts it again. **Settings → connected websites** disconnects one for good.

If nothing arrives: the website and SolCrypt must reach the same relay, SolCrypt must still be listening, and a request is gone after three minutes. Ask again on the website.

The rules are in [design/DESIGN.md](../design/DESIGN.md) under Website sign-in. The code: `core/RemoteLink` (the link), `core/RemoteSession` (what may be answered), `core/Market` (requests in words), `core/Nip44`, `core/RelaySocket`, then `Remote` (connections, notifications), `RemoteService`, `RemoteActivity`.

### Trying it without your real vault

`TRIAL=1 android/build.sh` makes `build/solcrypt-trial.apk`: the same code as **SolCrypt Trial** (`app.solcrypt.trial`), with a made-up vault and identity, no autofill and no Sol. It installs beside the real app and can't see it. The password is on its first screen. It's signed with the debug key and must never be released.

### Checking it

- `android/test.sh`: the rules, with a made-up website.
- `node scripts/freeman/market.mjs <freemanmarket> <chromium>`: Freeman's real page against the real rules, from sign-in to a finished order. Prints every question a person would get.
- `scripts/nip46/run.sh`: the built app and Chrome on a throwaway Android, on GitHub only (`website-sign-in.yml`).

## Not done yet

- Import and export (the Go app's `solcrypt.import` / `solcrypt.export`) are not on the phone;
  use the desktop app.
- The health report is not shown on the phone.
- No autofill compatibility mode: Chrome fills through SolCrypt once "Autofill using another
  service" is chosen in Chrome's settings (Chrome 131+); Firefox and other browsers with native
  autofill work directly. No inline (keyboard) suggestions; the dropdown is used (inline ones
  need androidx's Slice format).
- The app → domain table is not pinned to the apps' signing certificates (they are not
  verified here), so it only orders the picker; it never fills an app by itself.
- Verify the full dropdown and picker flow on physical GrapheneOS. See the
  Android Autofill checklist in [TASKS.md](../TASKS.md).

For a profile photo or banner, check the file size, digest and expiration
on the separate Blossom authorization. Amethyst can request permission that
works on any Blossom server until expiry. Only approve immediately after
choosing your own image. SolCrypt cannot verify the image contents. If you
prefer, paste an HTTPS image URL you control into Avatar URL or Banner URL.
Review the resulting public profile separately. An additional empty identity
list approval can remove existing social proofs.

Nostr requests default to **Approve once** or **Cancel** after review in
the unlocked app. For an extra check, open **Identities → Nostr identity**.
Enter the master password and select biometric or password approval for
each request. An existing biometric choice stays in force. Invalidating
the biometric key requires a password. To return to single approval, use
**Use one-tap approvals while unlocked** in the same screen.
